//! Three-leg pairing with state-conditioned, atomic persistence and a durable outbox.
//! Implement `SessionStore` with durable transactions; the library never equates
//! an in-memory record or a remote signature with an actual human decision.
use crate::{
    crypto::{self, ConfirmationLeg, PairIdentity, Purpose, Transcript},
    messages,
    transport::{self, LinkKind, LinkPolicy},
    wire, Error, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
fn err(s: &str) -> Error {
    Error(s.into())
}
fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| err("malformed_payload"))
}
fn key(v: &Value) -> Result<Vec<u8>> {
    STANDARD
        .decode(string(v, "agreement_public_key")?)
        .map_err(|_| err("invalid_agreement_key"))
}
fn confirmation(v: &Value) -> Result<Vec<u8>> {
    STANDARD
        .decode(string(v, "key_confirmation")?)
        .map_err(|_| err("invalid_key_confirmation"))
}
fn date(now: i64) -> Result<String> {
    wire::format_timestamp(now)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Pending,
    AwaitingInitiatorAck,
    Active,
}
/// Intentionally no Debug: the outbox contains identity and capability-bearing links.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Session {
    session_id: String,
    phase: Phase,
    own_did: String,
    own_agreement: Vec<u8>,
    peer_did: Option<String>,
    peer_agreement: Option<Vec<u8>>,
    binding_hash: String,
    pair_id: Option<String>,
    outbound_link: String,
}
impl Session {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn own_did(&self) -> &str {
        &self.own_did
    }
    pub fn own_agreement_key(&self) -> &[u8] {
        &self.own_agreement
    }
    pub fn outbound_link(&self) -> &str {
        &self.outbound_link
    }
    pub fn active_pair_id(&self) -> Result<&str> {
        if self.phase != Phase::Active {
            return Err(err("pair_not_active"));
        }
        self.pair_id.as_deref().ok_or_else(|| err("missing_pair"))
    }
    pub fn peer_did(&self) -> Option<&str> {
        self.peer_did.as_deref()
    }
    pub fn peer_agreement_key(&self) -> Option<&[u8]> {
        self.peer_agreement.as_deref()
    }
}
/// Persistence adapter must commit the row AND its outbound link atomically.
/// `insert` MUST atomically insert-if-absent, refusing duplicate session IDs without writes.
/// `replace` must compare the entire prior row in a single transaction, rejecting
/// races/replays. Errors must leave state unchanged. Retain active rows across
/// restarts; losing durable state reopens protocol replay windows.
pub trait SessionStore {
    fn load(&self, session_id: &str) -> Result<Option<Session>>;
    fn insert(&mut self, row: &Session) -> Result<()>;
    fn replace(&mut self, expected: &Session, next: &Session) -> Result<()>;
}
/// Local application assertion only; NEVER evidence of peer human consent.
pub struct HumanApproval {
    _private: (),
}
impl HumanApproval {
    pub fn after_affirmative_action() -> Self {
        Self { _private: () }
    }
}
fn own(row: &Session, id: &PairIdentity) -> Result<()> {
    if row.own_did != id.did()? || row.own_agreement != id.agreement_public() {
        return Err(err("local_identity_mismatch"));
    }
    Ok(())
}
fn signed_link(
    kind: LinkKind,
    purpose: Purpose,
    session: &str,
    v: Value,
    id: &PairIdentity,
    p: &LinkPolicy,
) -> Result<(String, String)> {
    let wire_kind = match kind {
        LinkKind::ConnectRequest => "connect_request",
        LinkKind::ConnectAccept => "connect_accept",
        LinkKind::ConnectAck => "connect_ack",
        _ => return Err(err("invalid_link_kind")),
    };
    let value = messages::normalize(wire_kind, &v)?;
    let jws = crypto::jws_sign(purpose, &wire::canonical_json(&value)?, id.signing_secret())?;
    let link = transport::build_link(kind, session, &json!({"jws":jws}), p)?;
    Ok((jws, link))
}
fn verified(raw: &str, kind: LinkKind, p: &LinkPolicy, now: i64) -> Result<(Value, String)> {
    let value = transport::parse_link(raw, kind, p, now)?;
    let untrusted = transport::parse_untrusted_link(raw, kind, p)?;
    Ok((value, string(&untrusted.payload, "jws")?.into()))
}
pub fn begin<S: SessionStore>(
    store: &mut S,
    id: &PairIdentity,
    session: &str,
    name: &str,
    now: i64,
    p: &LinkPolicy,
) -> Result<String> {
    let (jws, link) = signed_link(
        LinkKind::ConnectRequest,
        Purpose::ConnectRequest,
        session,
        json!({"display_name":name,"signing_did":id.did()?,"agreement_public_key":STANDARD.encode(id.agreement_public()),"sent_at":date(now)?,"session_id":session}),
        id,
        p,
    )?;
    store.insert(&Session {
        session_id: session.into(),
        phase: Phase::Pending,
        own_did: id.did()?,
        own_agreement: id.agreement_public().to_vec(),
        peer_did: None,
        peer_agreement: None,
        binding_hash: crypto::sha256_hex(jws.as_bytes()),
        pair_id: None,
        outbound_link: link.clone(),
    })?;
    Ok(link)
}
/// Verified proof-of-possession and freshness. The name is still self-asserted.
pub struct VerifiedRequest {
    value: Value,
    jws: String,
}
impl VerifiedRequest {
    pub fn from_link(raw: &str, p: &LinkPolicy, now: i64) -> Result<Self> {
        let (value, jws) = verified(raw, LinkKind::ConnectRequest, p, now)?;
        Ok(Self { value, jws })
    }
    pub fn display_name(&self) -> &str {
        self.value["display_name"].as_str().expect("validated")
    }
    pub fn session_id(&self) -> &str {
        self.value["session_id"].as_str().expect("validated")
    }
}
pub fn accept_request<S: SessionStore>(
    store: &mut S,
    id: &PairIdentity,
    request: VerifiedRequest,
    name: &str,
    now: i64,
    p: &LinkPolicy,
    _approval: HumanApproval,
) -> Result<String> {
    // Recheck freshness after the UI decision; a prompt may have remained open.
    transport::check_freshness(
        wire::parse_timestamp(string(&request.value, "sent_at")?)?,
        now,
        p.max_age_seconds,
        p.future_skew_seconds,
    )?;
    let session = request.session_id();
    let peer = string(&request.value, "signing_did")?;
    if peer == id.did()? {
        return Err(err("self_connect"));
    }
    let peer_key = key(&request.value)?;
    let binding = crypto::sha256_hex(request.jws.as_bytes());
    let transcript = Transcript {
        leg: ConfirmationLeg::Accept,
        session_id: session.into(),
        binding_hash: binding.clone(),
        initiator_did: peer.into(),
        initiator_agreement_key: peer_key.clone(),
        responder_did: id.did()?,
        responder_agreement_key: id.agreement_public().to_vec(),
    };
    let tag = transcript.tag(id.agreement_secret(), &peer_key)?;
    let (jws, link) = signed_link(
        LinkKind::ConnectAccept,
        Purpose::ConnectAccept,
        session,
        json!({"display_name":name,"signing_did":id.did()?,"agreement_public_key":STANDARD.encode(id.agreement_public()),"sent_at":date(now)?,"session_id":session,"request_hash":binding,"key_confirmation":STANDARD.encode(tag)}),
        id,
        p,
    )?;
    store.insert(&Session {
        session_id: session.into(),
        phase: Phase::AwaitingInitiatorAck,
        own_did: id.did()?,
        own_agreement: id.agreement_public().to_vec(),
        peer_did: Some(peer.into()),
        peer_agreement: Some(peer_key),
        binding_hash: crypto::sha256_hex(jws.as_bytes()),
        pair_id: None,
        outbound_link: link.clone(),
    })?;
    Ok(link)
}
pub fn receive_accept<S: SessionStore>(
    store: &mut S,
    id: &PairIdentity,
    raw: &str,
    now: i64,
    p: &LinkPolicy,
) -> Result<String> {
    let (v, jws) = verified(raw, LinkKind::ConnectAccept, p, now)?;
    let session = string(&v, "session_id")?;
    let row = store.load(session)?.ok_or_else(|| err("unknown_session"))?;
    if row.session_id != session {
        return Err(err("stored_session_mismatch"));
    }
    if row.phase != Phase::Pending {
        return Err(err("invalid_session_state"));
    }
    own(&row, id)?;
    let peer = string(&v, "signing_did")?;
    if peer == row.own_did {
        return Err(err("self_connect"));
    }
    if string(&v, "request_hash")? != row.binding_hash {
        return Err(err("request_hash_mismatch"));
    }
    let peer_key = key(&v)?;
    let mut transcript = Transcript {
        leg: ConfirmationLeg::Accept,
        session_id: session.into(),
        binding_hash: row.binding_hash.clone(),
        initiator_did: row.own_did.clone(),
        initiator_agreement_key: row.own_agreement.clone(),
        responder_did: peer.into(),
        responder_agreement_key: peer_key.clone(),
    };
    transcript.verify(id.agreement_secret(), &peer_key, &confirmation(&v)?)?;
    let binding = crypto::sha256_hex(jws.as_bytes());
    transcript.leg = ConfirmationLeg::Ack;
    transcript.binding_hash = binding.clone();
    let tag = transcript.tag(id.agreement_secret(), &peer_key)?;
    // Mint ACK BEFORE committing activation, and durably retain it for re-delivery.
    let (_, link) = signed_link(
        LinkKind::ConnectAck,
        Purpose::ConnectAck,
        session,
        json!({"session_id":session,"signing_did":id.did()?,"accept_hash":binding,"key_confirmation":STANDARD.encode(tag)}),
        id,
        p,
    )?;
    let mut next = row.clone();
    next.phase = Phase::Active;
    next.binding_hash = binding;
    next.peer_did = Some(peer.into());
    next.peer_agreement = Some(peer_key);
    next.pair_id = Some(crypto::pair_id(&row.own_did, peer)?);
    next.outbound_link = link.clone();
    store.replace(&row, &next)?;
    Ok(link)
}
pub fn receive_ack<S: SessionStore>(
    store: &mut S,
    id: &PairIdentity,
    raw: &str,
    now: i64,
    p: &LinkPolicy,
) -> Result<()> {
    let (v, _) = verified(raw, LinkKind::ConnectAck, p, now)?;
    let session = string(&v, "session_id")?;
    let row = store.load(session)?.ok_or_else(|| err("unknown_session"))?;
    if row.session_id != session {
        return Err(err("stored_session_mismatch"));
    }
    if row.phase != Phase::AwaitingInitiatorAck {
        return Err(err("invalid_session_state"));
    }
    own(&row, id)?;
    let peer = row.peer_did.as_deref().ok_or_else(|| err("missing_peer"))?;
    if string(&v, "signing_did")? != peer {
        return Err(err("peer_signer_mismatch"));
    }
    if peer == row.own_did {
        return Err(err("self_connect"));
    }
    if string(&v, "accept_hash")? != row.binding_hash {
        return Err(err("accept_hash_mismatch"));
    }
    let peer_key = row
        .peer_agreement
        .as_deref()
        .ok_or_else(|| err("missing_peer_key"))?;
    let t = Transcript {
        leg: ConfirmationLeg::Ack,
        session_id: session.into(),
        binding_hash: row.binding_hash.clone(),
        initiator_did: peer.into(),
        initiator_agreement_key: peer_key.into(),
        responder_did: row.own_did.clone(),
        responder_agreement_key: row.own_agreement.clone(),
    };
    t.verify(id.agreement_secret(), peer_key, &confirmation(&v)?)?;
    let mut next = row.clone();
    next.phase = Phase::Active;
    next.pair_id = Some(crypto::pair_id(&row.own_did, peer)?);
    store.replace(&row, &next)
}

impl Session {
    /// Local-storage format, not protocol wire. Contains bearer links: protect with
    /// the same access controls as pair keys, never send to peers or log it.
    pub fn to_persisted_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&json!({"storage_version":1,"session":self}))
            .map_err(|_| err("storage_encoding_failed"))
    }
    /// Restore a locally persisted row and validate all structural and outbox
    /// invariants. This detects corruption, not malicious rollback of local storage.
    pub fn from_persisted_bytes(bytes: &[u8], policy: &LinkPolicy) -> Result<Self> {
        let v = wire::parse_json(bytes)?;
        if v.get("storage_version").and_then(Value::as_u64) != Some(1) {
            return Err(err("unsupported_storage_version"));
        }
        #[derive(Deserialize)]
        struct Stored {
            session_id: String,
            phase: Phase,
            own_did: String,
            own_agreement: Vec<u8>,
            peer_did: Option<String>,
            peer_agreement: Option<Vec<u8>>,
            binding_hash: String,
            pair_id: Option<String>,
            outbound_link: String,
        }
        let stored: Stored = serde_json::from_value(
            v.get("session")
                .cloned()
                .ok_or_else(|| err("invalid_stored_session"))?,
        )
        .map_err(|_| err("invalid_stored_session"))?;
        let row = Self {
            session_id: stored.session_id,
            phase: stored.phase,
            own_did: stored.own_did,
            own_agreement: stored.own_agreement,
            peer_did: stored.peer_did,
            peer_agreement: stored.peer_agreement,
            binding_hash: stored.binding_hash,
            pair_id: stored.pair_id,
            outbound_link: stored.outbound_link,
        };
        row.validate_stored(policy)?;
        Ok(row)
    }
    fn validate_stored(&self, policy: &LinkPolicy) -> Result<()> {
        crypto::did_decode(&self.own_did)?;
        crypto::validate_agreement_key(&self.own_agreement)?;
        if self.binding_hash.len() != 64
            || !self
                .binding_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(err("invalid_stored_binding"));
        }
        let kinds = match self.phase {
            Phase::Pending => vec![LinkKind::ConnectRequest],
            Phase::AwaitingInitiatorAck => vec![LinkKind::ConnectAccept],
            Phase::Active => vec![LinkKind::ConnectAck, LinkKind::ConnectAccept],
        };
        let mut found = None;
        for kind in kinds {
            if let Ok(link) = transport::parse_untrusted_link(&self.outbound_link, kind, policy) {
                found = Some((kind, link));
                break;
            }
        }
        let (kind, link) = found.ok_or_else(|| err("invalid_stored_outbox"))?;
        if link.segment != self.session_id {
            return Err(err("stored_session_mismatch"));
        }
        let purpose = match kind {
            LinkKind::ConnectRequest => Purpose::ConnectRequest,
            LinkKind::ConnectAccept => Purpose::ConnectAccept,
            LinkKind::ConnectAck => Purpose::ConnectAck,
            _ => return Err(err("invalid_stored_outbox")),
        };
        let wire_kind = match kind {
            LinkKind::ConnectRequest => "connect_request",
            LinkKind::ConnectAccept => "connect_accept",
            _ => "connect_ack",
        };
        let jws = string(&link.payload, "jws")?;
        let v = messages::normalize(wire_kind, &crypto::verify_connect(purpose, jws)?)?;
        if string(&v, "session_id")? != self.session_id
            || string(&v, "signing_did")? != self.own_did
        {
            return Err(err("invalid_stored_outbox"));
        }
        if kind != LinkKind::ConnectAck && key(&v)? != self.own_agreement {
            return Err(err("local_identity_mismatch"));
        }
        if self.phase == Phase::Pending {
            if self.peer_did.is_some() || self.peer_agreement.is_some() || self.pair_id.is_some() {
                return Err(err("invalid_stored_session"));
            }
        } else {
            let peer = self
                .peer_did
                .as_deref()
                .ok_or_else(|| err("missing_peer"))?;
            crypto::did_decode(peer)?;
            if peer == self.own_did {
                return Err(err("self_connect"));
            }
            crypto::validate_agreement_key(
                self.peer_agreement
                    .as_deref()
                    .ok_or_else(|| err("missing_peer_key"))?,
            )?;
            if self.phase == Phase::Active {
                if self.pair_id.as_deref() != Some(crypto::pair_id(&self.own_did, peer)?.as_str()) {
                    return Err(err("invalid_stored_pair"));
                }
            } else if self.pair_id.is_some() {
                return Err(err("invalid_stored_session"));
            }
        }
        if kind == LinkKind::ConnectAck && string(&v, "accept_hash")? != self.binding_hash {
            return Err(err("invalid_stored_binding"));
        }
        if kind != LinkKind::ConnectAck && crypto::sha256_hex(jws.as_bytes()) != self.binding_hash {
            return Err(err("invalid_stored_binding"));
        }
        Ok(())
    }
}
