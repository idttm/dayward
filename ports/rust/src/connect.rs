//! Three-leg pairing, wire 0.2 (PROTOCOL.md §8, §8.9, §8.10): Ed25519-signed links that stay
//! under 1.5 KB, and two composite-signed PQ carriers posted to the relay BEFORE the link that
//! names them is shared.
//!
//! Two layers:
//! * a stateless core that mirrors the spec's flow — [`make_request`], [`make_accept`] (+ the
//!   leg-2 carrier), [`make_ack`] (+ the leg-3 carrier, the initiator's [`EstablishedPair`]) and
//!   [`complete_as_responder`] — with the carrier relay left to the caller;
//! * a stateful layer ([`begin`], [`accept_request`], [`receive_accept`], [`receive_ack`]) that
//!   runs the core against a [`SessionStore`] and a [`CarrierRelay`], with state-conditioned,
//!   atomic persistence and a durable outbox.
//!
//! Implement `SessionStore` with durable transactions; the library never equates an in-memory
//! record or a remote signature with an actual human decision.
use crate::{
    crypto::{self, ConfirmationLeg, KeySource, PairIdentity, Purpose, Transcript},
    messages,
    pq::{self, ConnectCarrierBinding, PairSecret, PairSecretParties},
    transport::{self, LinkKind, LinkPolicy},
    wire, Error, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
fn err(s: &str) -> Error {
    Error(s.into())
}
fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| err("malformed_payload"))
}
/// A standard-base64 field of an already validated message.
fn bytes(v: &Value, k: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(string(v, k)?)
        .map_err(|_| err("malformed_payload"))
}
fn fixed<const N: usize>(v: &Value, k: &str) -> Result<[u8; N]> {
    bytes(v, k)?
        .try_into()
        .map_err(|_| err("malformed_payload"))
}
fn date(now: i64) -> Result<String> {
    wire::format_timestamp(now)
}
fn kind_names(kind: LinkKind) -> Result<(Purpose, &'static str)> {
    Ok(match kind {
        LinkKind::ConnectRequest => (Purpose::ConnectRequest, "connect_request"),
        LinkKind::ConnectAccept => (Purpose::ConnectAccept, "connect_accept"),
        LinkKind::ConnectAck => (Purpose::ConnectAck, "connect_ack"),
        LinkKind::Invite => return Err(err("invalid_link_kind")),
    })
}
/// Sign a link leg (classical EdDSA) over its canonical wire JSON and build its `#j=` link.
fn signed_link(
    kind: LinkKind,
    session: &str,
    v: Value,
    id: &PairIdentity,
    p: &LinkPolicy,
) -> Result<(String, String)> {
    let (purpose, wire_kind) = kind_names(kind)?;
    let value = messages::normalize(wire_kind, &v)?;
    let jws = crypto::jws_sign(purpose, &wire::canonical_json(&value)?, id)?;
    let link = transport::build_connect_link(kind, session, &jws, p)?;
    Ok((jws, link))
}
/// Verify one of our OWN earlier link legs (the stored outbox, a "sent" argument).
fn own_leg(kind: LinkKind, jws: &str, id: &PairIdentity) -> Result<Value> {
    let (purpose, wire_kind) = kind_names(kind)?;
    let v = messages::normalize(wire_kind, &crypto::verify_connect(purpose, jws)?)?;
    if string(&v, "signing_did")? != id.did()? {
        return Err(err("not_own_message"));
    }
    Ok(v)
}

/// A carrier to POST before its link is shared: `body` is the compact JWS, `message_id` the
/// lowercase hex of its SHA-256 (a retry with the same bytes is idempotent at the relay).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingCarrier {
    pub mailbox: String,
    pub message_id: String,
    pub body: String,
}
impl OutgoingCarrier {
    fn new(capability: &[u8; 16], body: String) -> Result<Self> {
        Ok(Self {
            mailbox: pq::carrier_mailbox(capability)?,
            message_id: pq::carrier_message_id(body.as_bytes()),
            body,
        })
    }
}
/// The relay seam for PQ carriers (TRANSPORT.md §13.12). `post` must fail if the relay did
/// not store the body (the link is then NOT shared); `fetch` returns the mailbox's bodies.
pub trait CarrierRelay {
    fn post(&mut self, carrier: &OutgoingCarrier) -> Result<()>;
    fn fetch(&mut self, mailbox: &str) -> Result<Vec<String>>;
}
/// An in-memory relay (dedupe by `messageId`, append order kept), for tests and examples.
#[derive(Default)]
pub struct MemoryCarrierRelay {
    mailboxes: BTreeMap<String, Vec<(String, String)>>,
}
impl MemoryCarrierRelay {
    pub fn new() -> Self {
        Self::default()
    }
    /// Append any body, as anyone holding the link could.
    pub fn append(&mut self, mailbox: &str, message_id: &str, body: &str) {
        let rows = self.mailboxes.entry(mailbox.into()).or_default();
        if !rows.iter().any(|(id, _)| id == message_id) {
            rows.push((message_id.into(), body.into()));
        }
    }
    /// Drop a mailbox (relay retention expiry, or a carrier that never arrived).
    pub fn clear(&mut self, mailbox: &str) {
        self.mailboxes.remove(mailbox);
    }
}
impl CarrierRelay for MemoryCarrierRelay {
    fn post(&mut self, c: &OutgoingCarrier) -> Result<()> {
        self.append(&c.mailbox, &c.message_id, &c.body);
        Ok(())
    }
    fn fetch(&mut self, mailbox: &str) -> Result<Vec<String>> {
        Ok(self
            .mailboxes
            .get(mailbox)
            .map(|rows| rows.iter().map(|(_, b)| b.clone()).collect())
            .unwrap_or_default())
    }
}
/// The HTTPS relay binding as a carrier relay: append, then one page from cursor 0.
impl<T: transport::HttpTransport> CarrierRelay for transport::RelayClient<T> {
    fn post(&mut self, c: &OutgoingCarrier) -> Result<()> {
        self.append(&c.mailbox, &c.message_id, &c.body)
            .map(|_| ())
            .map_err(|e| match e {
                transport::ClientError::Local(e) => e,
                transport::ClientError::Remote(r) => Error(r.code.to_string()),
            })
    }
    fn fetch(&mut self, mailbox: &str) -> Result<Vec<String>> {
        self.list_default(mailbox, 0)
            .map(|page| page.messages.into_iter().map(|m| m.body).collect())
            .map_err(|e| match e {
                transport::ClientError::Local(e) => e,
                transport::ClientError::Remote(r) => Error(r.code.to_string()),
            })
    }
}

/// A verified incoming link leg: proof of possession, wire fields, path binding and (legs 1
/// and 2) freshness. The display name is still self-asserted.
#[derive(Clone)]
pub struct VerifiedLeg {
    kind: LinkKind,
    value: Value,
    jws: String,
}
impl VerifiedLeg {
    pub fn from_link(raw: &str, kind: LinkKind, p: &LinkPolicy, now: i64) -> Result<Self> {
        let value = transport::parse_link(raw, kind, p, now)?;
        let untrusted = transport::parse_untrusted_link(raw, kind, p)?;
        Ok(Self {
            kind,
            value,
            jws: untrusted.jws()?.into(),
        })
    }
    pub fn kind(&self) -> LinkKind {
        self.kind
    }
    pub fn jws(&self) -> &str {
        &self.jws
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn session_id(&self) -> &str {
        self.value["session_id"].as_str().expect("validated")
    }
    pub fn signing_did(&self) -> &str {
        self.value["signing_did"].as_str().expect("validated")
    }
    /// Legs 1 and 2 only.
    pub fn display_name(&self) -> Option<&str> {
        self.value.get("display_name").and_then(Value::as_str)
    }
    /// `request_hash` / `accept_hash` as the next leg must quote it: SHA-256 of the JWS text.
    pub fn hash(&self) -> String {
        crypto::sha256_hex(self.jws.as_bytes())
    }
    fn expect(self, kind: LinkKind) -> Result<Self> {
        if self.kind != kind {
            return Err(err("invalid_link_kind"));
        }
        Ok(self)
    }
}
/// A verified leg 1. The name is self-asserted; show it, ask the human.
pub type VerifiedRequest = VerifiedLeg;

/// What a completed pairing gives each side: everything the pair row must store.
pub struct EstablishedPair {
    pub pair_id: String,
    pub peer_did: String,
    pub peer_agreement_key: Vec<u8>,
    /// The peer's ML-DSA-65 key, PINNED: every later composite signature from the peer
    /// verifies under it, and a different key is a different peer.
    pub peer_pq_signing_key: Vec<u8>,
    pub pair_secret: PairSecret,
}

/// Leg 1, built by the initiator.
pub struct OutgoingRequest {
    pub jws: String,
    pub link: String,
}
/// Leg 2: POST `carrier` first, share `link` only after the POST succeeded.
pub struct OutgoingAccept {
    pub jws: String,
    pub link: String,
    pub carrier: OutgoingCarrier,
}
/// Leg 3: POST `carrier` before anything irreversible, then share `link`. `pair` is what the
/// initiator stores when it goes active.
pub struct OutgoingAck {
    pub jws: String,
    pub link: String,
    pub carrier: OutgoingCarrier,
    pub pair: EstablishedPair,
}

/// Build leg 1 (`rdv-connect-req-v2+jws`, Ed25519). It carries the SHA-256 commitment to the
/// initiator's ML-DSA-65 key, never the key itself.
pub fn make_request(
    initiator: &PairIdentity,
    display_name: &str,
    sent_at: i64,
    session_id: &str,
    p: &LinkPolicy,
) -> Result<OutgoingRequest> {
    let (jws, link) = signed_link(
        LinkKind::ConnectRequest,
        session_id,
        json!({
            "display_name": messages::truncate_display_name(display_name),
            "signing_did": initiator.did()?,
            "agreement_public_key": STANDARD.encode(initiator.agreement_public()),
            "sent_at": date(sent_at)?,
            "session_id": session_id,
            "initiator_pq_signing_key_commitment": STANDARD.encode(initiator.pq_signing_key_commitment()),
        }),
        initiator,
        p,
    )?;
    Ok(OutgoingRequest { jws, link })
}

/// Build leg 2 and its carrier, answering a verified leg 1. The key confirmation is
/// X25519-keyed (`rdv-kc-v1`): no PairSecret exists before the initiator encapsulates.
pub fn make_accept(
    request: &VerifiedRequest,
    responder: &PairIdentity,
    display_name: &str,
    sent_at: i64,
    p: &LinkPolicy,
) -> Result<OutgoingAccept> {
    if request.kind != LinkKind::ConnectRequest {
        return Err(err("invalid_link_kind"));
    }
    let me = responder.did()?;
    let peer = request.signing_did();
    if peer == me {
        return Err(err("peer_mismatch"));
    }
    let session = request.session_id();
    let peer_key = bytes(&request.value, "agreement_public_key")?;
    let request_hash = request.hash();
    let tag = Transcript {
        leg: ConfirmationLeg::Accept,
        session_id: session.into(),
        binding_hash: request_hash.clone(),
        initiator_did: peer.into(),
        initiator_agreement_key: peer_key.clone(),
        responder_did: me.clone(),
        responder_agreement_key: responder.agreement_public().to_vec(),
    }
    .tag(KeySource::X25519 {
        own_private: responder.agreement_secret(),
        peer_agreement: &peer_key,
    })?;
    let capability: [u8; 16] = pq::random()?;
    let carrier_value = messages::normalize(
        "connect_accept_carrier",
        &json!({
            "session_id": session,
            "signing_did": me,
            "request_hash": request_hash,
            "pq_carrier_capability": STANDARD.encode(capability),
            "pq_signing_public_key": STANDARD.encode(responder.pq_signing_public()),
            "kem_public_key": STANDARD.encode(responder.kem_public()),
        }),
    )?;
    let carrier = crypto::jws_sign(
        Purpose::ConnectAcceptCarrier,
        &wire::canonical_json(&carrier_value)?,
        responder,
    )?;
    let carrier_hash = pq::carrier_hash(carrier.as_bytes());
    let (jws, link) = signed_link(
        LinkKind::ConnectAccept,
        session,
        json!({
            "display_name": messages::truncate_display_name(display_name),
            "signing_did": me,
            "agreement_public_key": STANDARD.encode(responder.agreement_public()),
            "sent_at": date(sent_at)?,
            "session_id": session,
            "request_hash": request_hash,
            "key_confirmation": STANDARD.encode(tag),
            "pq_carrier_capability": STANDARD.encode(capability),
            "pq_carrier_hash": STANDARD.encode(carrier_hash),
        }),
        responder,
        p,
    )?;
    Ok(OutgoingAccept {
        jws,
        link,
        carrier: OutgoingCarrier::new(&capability, carrier)?,
    })
}

/// A carrier that passed §8.10.3: its ML-DSA-65 key (now provable for the link's DID) and the
/// KEM field (`kem_public_key` on leg 2, `kem_ciphertext` on leg 3).
pub struct VerifiedCarrier {
    pub pq_signing_public_key: Vec<u8>,
    pub kem: Vec<u8>,
}
/// §8.10.3 steps 2–7 for the carrier of a verified leg-2 or leg-3 link. `commitment` is leg 1's
/// `initiator_pq_signing_key_commitment` and is required for leg 3.
pub fn verify_carrier(
    link: &VerifiedLeg,
    candidates: &[String],
    commitment: Option<&[u8]>,
) -> Result<VerifiedCarrier> {
    let (purpose, wire_kind, binding_key, kem_key) = match link.kind {
        LinkKind::ConnectAccept => (
            Purpose::ConnectAcceptCarrier,
            "connect_accept_carrier",
            "request_hash",
            "kem_public_key",
        ),
        LinkKind::ConnectAck => (
            Purpose::ConnectAckCarrier,
            "connect_ack_carrier",
            "accept_hash",
            "kem_ciphertext",
        ),
        _ => return Err(err("invalid_link_kind")),
    };
    // 2. Select by hash: nothing in a body is decoded before its hash matches.
    let expected = bytes(&link.value, "pq_carrier_hash")?;
    let index = pq::select_carrier(candidates, &expected)?;
    let compact = &candidates[index];
    // 3. Shape and pinned carrier header (JWS errors pass through), then the payload's fields.
    let payload = crypto::jws_payload_for_purpose(purpose, compact)?;
    let carrier = messages::decode(wire_kind, &payload)?;
    // 4. Signer.
    if string(&carrier, "signing_did")? != link.signing_did() {
        return Err(err("carrier_signer_mismatch"));
    }
    // 5. Binding to this link.
    for k in ["session_id", "pq_carrier_capability", binding_key] {
        if carrier.get(k) != link.value.get(k) {
            return Err(err("carrier_binding_mismatch"));
        }
    }
    let pq_key = bytes(&carrier, "pq_signing_public_key")?;
    // 6. Leg 3: the ML-DSA-65 key must be the one leg 1 committed to, before the signature.
    if link.kind == LinkKind::ConnectAck {
        let commitment = commitment.ok_or_else(|| err("pq_signing_key_commitment_mismatch"))?;
        pq::check_pq_signing_key_commitment(&pq_key, commitment)?;
    }
    // 7. The composite signature under the DID's Ed25519 key and the carrier's ML-DSA-65 key.
    let ed = crypto::did_decode(link.signing_did())?;
    crypto::jws_verify(purpose, compact, &ed, Some(&pq_key))?;
    Ok(VerifiedCarrier {
        pq_signing_public_key: pq_key,
        kem: bytes(&carrier, kem_key)?,
    })
}

/// Leg 2 received by the initiator (§8.6): gate, verify the X25519-keyed tag, verify the leg-2
/// carrier, encapsulate, derive the PairSecret over the connect transcript, and build leg 3 and
/// its carrier. Nothing here is irreversible: the caller posts the carrier, then goes active.
pub fn make_ack(
    sent_request_jws: &str,
    accept: &VerifiedLeg,
    accept_carrier_candidates: &[String],
    initiator: &PairIdentity,
    p: &LinkPolicy,
) -> Result<OutgoingAck> {
    if accept.kind != LinkKind::ConnectAccept {
        return Err(err("invalid_link_kind"));
    }
    let request = own_leg(LinkKind::ConnectRequest, sent_request_jws, initiator)?;
    let me = initiator.did()?;
    let session = accept.session_id();
    if string(&request, "session_id")? != session {
        return Err(err("session_mismatch"));
    }
    let peer = accept.signing_did();
    if peer == me {
        return Err(err("peer_mismatch"));
    }
    let request_hash = crypto::sha256_hex(sent_request_jws.as_bytes());
    if string(&accept.value, "request_hash")? != request_hash {
        return Err(err("request_hash_mismatch"));
    }
    let peer_key = bytes(&accept.value, "agreement_public_key")?;
    let mut transcript = Transcript {
        leg: ConfirmationLeg::Accept,
        session_id: session.into(),
        binding_hash: request_hash,
        initiator_did: me.clone(),
        initiator_agreement_key: initiator.agreement_public().to_vec(),
        responder_did: peer.into(),
        responder_agreement_key: peer_key.clone(),
    };
    let x25519 = KeySource::X25519 {
        own_private: initiator.agreement_secret(),
        peer_agreement: &peer_key,
    };
    transcript.verify(x25519, &bytes(&accept.value, "key_confirmation")?)?;
    let carrier = verify_carrier(accept, accept_carrier_candidates, None)?;
    let (ciphertext, ss) = pq::xwing_encapsulate(&carrier.kem)?;
    let accept_hash = accept.hash();
    let ack_capability: [u8; 16] = pq::random()?;
    let ack_carrier_value = messages::normalize(
        "connect_ack_carrier",
        &json!({
            "session_id": session,
            "signing_did": me,
            "accept_hash": accept_hash,
            "pq_carrier_capability": STANDARD.encode(ack_capability),
            "pq_signing_public_key": STANDARD.encode(initiator.pq_signing_public()),
            "kem_ciphertext": STANDARD.encode(&ciphertext),
        }),
    )?;
    let ack_carrier = crypto::jws_sign(
        Purpose::ConnectAckCarrier,
        &wire::canonical_json(&ack_carrier_value)?,
        initiator,
    )?;
    let ack_hash = pq::carrier_hash(ack_carrier.as_bytes());
    let binding = ConnectCarrierBinding {
        accept_capability: fixed(&accept.value, "pq_carrier_capability")?,
        accept_hash: fixed(&accept.value, "pq_carrier_hash")?,
        ack_capability,
        ack_hash,
    };
    let parties = PairSecretParties {
        initiator_did: me.clone(),
        initiator_agreement_key: initiator.agreement_public().to_vec(),
        initiator_pq_signing_key: initiator.pq_signing_public(),
        responder_did: peer.into(),
        responder_agreement_key: peer_key.clone(),
        responder_pq_signing_key: carrier.pq_signing_public_key.clone(),
        responder_kem_public_key: carrier.kem.clone(),
    };
    let pair_id = crypto::pair_id(&me, peer)?;
    let z = crypto::shared_secret(initiator.agreement_secret(), &peer_key)?;
    let secret = pq::derive_pair_secret(
        z.as_ref(),
        ss.as_ref(),
        &pair_id,
        &parties.transcript(&ciphertext, Some(&binding))?,
    )?;
    transcript.leg = ConfirmationLeg::Ack;
    transcript.binding_hash = accept_hash.clone();
    let tag = transcript.tag(KeySource::PairSecret(&secret))?;
    let (jws, link) = signed_link(
        LinkKind::ConnectAck,
        session,
        json!({
            "session_id": session,
            "signing_did": me,
            "accept_hash": accept_hash,
            "key_confirmation": STANDARD.encode(tag),
            "pq_carrier_capability": STANDARD.encode(ack_capability),
            "pq_carrier_hash": STANDARD.encode(ack_hash),
        }),
        initiator,
        p,
    )?;
    Ok(OutgoingAck {
        jws,
        link,
        carrier: OutgoingCarrier::new(&ack_capability, ack_carrier)?,
        pair: EstablishedPair {
            pair_id,
            peer_did: peer.into(),
            peer_agreement_key: peer_key,
            peer_pq_signing_key: carrier.pq_signing_public_key,
            pair_secret: secret,
        },
    })
}

/// Leg 3 received by the responder (§8.6): gate, verify the leg-3 carrier (its ML-DSA-65 key
/// against leg 1's commitment), decapsulate, derive the PairSecret, verify the PairSecret-keyed
/// tag. Pure: nothing may be written before this returns `Ok`.
pub fn complete_as_responder(
    received_request_jws: &str,
    sent_accept_jws: &str,
    ack: &VerifiedLeg,
    ack_carrier_candidates: &[String],
    responder: &PairIdentity,
) -> Result<EstablishedPair> {
    if ack.kind != LinkKind::ConnectAck {
        return Err(err("invalid_link_kind"));
    }
    let request = messages::normalize(
        "connect_request",
        &crypto::verify_connect(Purpose::ConnectRequest, received_request_jws)?,
    )?;
    let accept = own_leg(LinkKind::ConnectAccept, sent_accept_jws, responder)?;
    let me = responder.did()?;
    let session = ack.session_id();
    if string(&request, "session_id")? != session || string(&accept, "session_id")? != session {
        return Err(err("session_mismatch"));
    }
    if string(&accept, "request_hash")? != crypto::sha256_hex(received_request_jws.as_bytes()) {
        return Err(err("request_hash_mismatch"));
    }
    let peer = string(&request, "signing_did")?;
    if ack.signing_did() != peer || peer == me {
        return Err(err("peer_mismatch"));
    }
    let accept_hash = crypto::sha256_hex(sent_accept_jws.as_bytes());
    if string(&ack.value, "accept_hash")? != accept_hash {
        return Err(err("accept_hash_mismatch"));
    }
    let commitment = bytes(&request, "initiator_pq_signing_key_commitment")?;
    let carrier = verify_carrier(ack, ack_carrier_candidates, Some(&commitment))?;
    let ss = responder.decapsulate(&carrier.kem)?;
    let peer_key = bytes(&request, "agreement_public_key")?;
    let binding = ConnectCarrierBinding {
        accept_capability: fixed(&accept, "pq_carrier_capability")?,
        accept_hash: fixed(&accept, "pq_carrier_hash")?,
        ack_capability: fixed(&ack.value, "pq_carrier_capability")?,
        ack_hash: fixed(&ack.value, "pq_carrier_hash")?,
    };
    let parties = PairSecretParties {
        initiator_did: peer.into(),
        initiator_agreement_key: peer_key.clone(),
        initiator_pq_signing_key: carrier.pq_signing_public_key.clone(),
        responder_did: me.clone(),
        responder_agreement_key: responder.agreement_public().to_vec(),
        responder_pq_signing_key: responder.pq_signing_public(),
        responder_kem_public_key: responder.kem_public(),
    };
    let pair_id = crypto::pair_id(peer, &me)?;
    let z = crypto::shared_secret(responder.agreement_secret(), &peer_key)?;
    let secret = pq::derive_pair_secret(
        z.as_ref(),
        ss.as_ref(),
        &pair_id,
        &parties.transcript(&carrier.kem, Some(&binding))?,
    )?;
    Transcript {
        leg: ConfirmationLeg::Ack,
        session_id: session.into(),
        binding_hash: accept_hash,
        initiator_did: peer.into(),
        initiator_agreement_key: peer_key.clone(),
        responder_did: me,
        responder_agreement_key: responder.agreement_public().to_vec(),
    }
    .verify(
        KeySource::PairSecret(&secret),
        &bytes(&ack.value, "key_confirmation")?,
    )?;
    Ok(EstablishedPair {
        pair_id,
        peer_did: peer.into(),
        peer_agreement_key: peer_key,
        peer_pq_signing_key: carrier.pq_signing_public_key,
        pair_secret: secret,
    })
}

// ---------------------------------------------------------------------------------------------
// The stateful layer.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Pending,
    AwaitingInitiatorAck,
    Active,
}
/// Intentionally no Debug: the row holds bearer links and, once active, the pair secret.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Session {
    session_id: String,
    phase: Phase,
    own_did: String,
    own_agreement: Vec<u8>,
    peer_did: Option<String>,
    peer_agreement: Option<Vec<u8>>,
    /// Responder, awaiting the ack: the received leg-1 JWS (its commitment and keys).
    peer_request_jws: Option<String>,
    /// Active: the peer's pinned ML-DSA-65 key.
    peer_pq_signing_key: Option<Vec<u8>>,
    /// Active: the 32-byte PairSecret. Keep the persisted row in the platform keychain.
    pair_secret: Option<Vec<u8>>,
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
    /// The peer's pinned ML-DSA-65 key (active rows only).
    pub fn peer_pq_signing_key(&self) -> Option<&[u8]> {
        self.peer_pq_signing_key.as_deref()
    }
    /// The pair's hybrid secret (active rows only).
    pub fn pair_secret(&self) -> Result<PairSecret> {
        if self.phase != Phase::Active {
            return Err(err("pair_not_active"));
        }
        PairSecret::from_bytes(
            self.pair_secret
                .as_deref()
                .ok_or_else(|| err("missing_pair"))?,
        )
    }
    /// The active pair's long-term relay mailbox (TRANSPORT.md §13.11).
    pub fn mailbox_address(&self) -> Result<String> {
        self.pair_secret()?.mailbox_address(self.active_pair_id()?)
    }
    fn outbound_jws(&self, kind: LinkKind, policy: &LinkPolicy) -> Result<String> {
        Ok(
            transport::parse_untrusted_link(&self.outbound_link, kind, policy)?
                .jws()?
                .to_owned(),
        )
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
fn load_row<S: SessionStore>(
    store: &S,
    session: &str,
    phase: Phase,
    id: &PairIdentity,
) -> Result<Session> {
    let row = store.load(session)?.ok_or_else(|| err("unknown_session"))?;
    if row.session_id != session {
        return Err(err("stored_session_mismatch"));
    }
    if row.phase != phase {
        return Err(err("invalid_session_state"));
    }
    own(&row, id)?;
    Ok(row)
}
/// Leg 1: mint and durably record the request; returns the link to share.
pub fn begin<S: SessionStore>(
    store: &mut S,
    id: &PairIdentity,
    session: &str,
    name: &str,
    now: i64,
    p: &LinkPolicy,
) -> Result<String> {
    let out = make_request(id, name, now, session, p)?;
    store.insert(&Session {
        session_id: session.into(),
        phase: Phase::Pending,
        own_did: id.did()?,
        own_agreement: id.agreement_public().to_vec(),
        peer_did: None,
        peer_agreement: None,
        peer_request_jws: None,
        peer_pq_signing_key: None,
        pair_secret: None,
        binding_hash: crypto::sha256_hex(out.jws.as_bytes()),
        pair_id: None,
        outbound_link: out.link.clone(),
    })?;
    Ok(out.link)
}
/// Leg 2, after the human accepted: POST the carrier, record the row, return the link.
#[allow(clippy::too_many_arguments)]
pub fn accept_request<S: SessionStore, R: CarrierRelay>(
    store: &mut S,
    relay: &mut R,
    id: &PairIdentity,
    request: VerifiedRequest,
    name: &str,
    now: i64,
    p: &LinkPolicy,
    _approval: HumanApproval,
) -> Result<String> {
    let request = request.expect(LinkKind::ConnectRequest)?;
    // Recheck freshness after the UI decision; a prompt may have remained open.
    transport::check_freshness(
        wire::parse_timestamp(string(&request.value, "sent_at")?)?,
        now,
        p.max_age_seconds,
        p.future_skew_seconds,
    )?;
    let out = make_accept(&request, id, name, now, p)?;
    // The carrier reaches the relay before the link exists anywhere else (§8.10.2).
    relay.post(&out.carrier)?;
    store.insert(&Session {
        session_id: request.session_id().into(),
        phase: Phase::AwaitingInitiatorAck,
        own_did: id.did()?,
        own_agreement: id.agreement_public().to_vec(),
        peer_did: Some(request.signing_did().into()),
        peer_agreement: Some(bytes(&request.value, "agreement_public_key")?),
        peer_request_jws: Some(request.jws.clone()),
        peer_pq_signing_key: None,
        pair_secret: None,
        binding_hash: crypto::sha256_hex(out.jws.as_bytes()),
        pair_id: None,
        outbound_link: out.link.clone(),
    })?;
    Ok(out.link)
}
/// Leg 2 received by the initiator: verify everything, POST the ack carrier, then atomically go
/// active with the ack link in the outbox. Returns the ack link to share.
pub fn receive_accept<S: SessionStore, R: CarrierRelay>(
    store: &mut S,
    relay: &mut R,
    id: &PairIdentity,
    raw: &str,
    now: i64,
    p: &LinkPolicy,
) -> Result<String> {
    let accept = VerifiedLeg::from_link(raw, LinkKind::ConnectAccept, p, now)?;
    let row = load_row(store, accept.session_id(), Phase::Pending, id)?;
    let sent_request = row.outbound_jws(LinkKind::ConnectRequest, p)?;
    if crypto::sha256_hex(sent_request.as_bytes()) != row.binding_hash {
        return Err(err("invalid_stored_binding"));
    }
    let mailbox = pq::carrier_mailbox(&fixed::<16>(&accept.value, "pq_carrier_capability")?)?;
    let candidates = relay.fetch(&mailbox)?;
    let out = make_ack(&sent_request, &accept, &candidates, id, p)?;
    // POST before anything irreversible; mint the ack before committing activation.
    relay.post(&out.carrier)?;
    let mut next = row.clone();
    next.phase = Phase::Active;
    next.binding_hash = accept.hash();
    next.peer_did = Some(out.pair.peer_did.clone());
    next.peer_agreement = Some(out.pair.peer_agreement_key.clone());
    next.peer_pq_signing_key = Some(out.pair.peer_pq_signing_key.clone());
    next.pair_secret = Some(out.pair.pair_secret.as_bytes().to_vec());
    next.pair_id = Some(out.pair.pair_id.clone());
    next.outbound_link = out.link.clone();
    store.replace(&row, &next)?;
    Ok(out.link)
}
/// Leg 3 received by the responder: verify, decapsulate, confirm, then atomically go active.
pub fn receive_ack<S: SessionStore, R: CarrierRelay>(
    store: &mut S,
    relay: &mut R,
    id: &PairIdentity,
    raw: &str,
    now: i64,
    p: &LinkPolicy,
) -> Result<()> {
    let ack = VerifiedLeg::from_link(raw, LinkKind::ConnectAck, p, now)?;
    let row = load_row(store, ack.session_id(), Phase::AwaitingInitiatorAck, id)?;
    let peer = row.peer_did.as_deref().ok_or_else(|| err("missing_peer"))?;
    if ack.signing_did() != peer || peer == row.own_did {
        return Err(err("peer_mismatch"));
    }
    // Cheap gate before any relay or KEM work.
    if string(&ack.value, "accept_hash")? != row.binding_hash {
        return Err(err("accept_hash_mismatch"));
    }
    let request = row
        .peer_request_jws
        .as_deref()
        .ok_or_else(|| err("invalid_stored_session"))?;
    let sent_accept = row.outbound_jws(LinkKind::ConnectAccept, p)?;
    let mailbox = pq::carrier_mailbox(&fixed::<16>(&ack.value, "pq_carrier_capability")?)?;
    let candidates = relay.fetch(&mailbox)?;
    let pair = complete_as_responder(request, &sent_accept, &ack, &candidates, id)?;
    let mut next = row.clone();
    next.phase = Phase::Active;
    next.peer_request_jws = None;
    next.peer_pq_signing_key = Some(pair.peer_pq_signing_key.clone());
    next.pair_secret = Some(pair.pair_secret.as_bytes().to_vec());
    next.pair_id = Some(pair.pair_id.clone());
    store.replace(&row, &next)
}

impl Session {
    /// Local-storage format, not protocol wire. Contains bearer links and the pair secret:
    /// protect with the same access controls as pair keys, never send to peers or log it.
    pub fn to_persisted_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&json!({"storage_version":2,"session":self}))
            .map_err(|_| err("storage_encoding_failed"))
    }
    /// Restore a locally persisted row and validate all structural and outbox
    /// invariants. This detects corruption, not malicious rollback of local storage.
    pub fn from_persisted_bytes(bytes: &[u8], policy: &LinkPolicy) -> Result<Self> {
        let v = wire::parse_json(bytes)?;
        if v.get("storage_version").and_then(Value::as_u64) != Some(2) {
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
            peer_request_jws: Option<String>,
            peer_pq_signing_key: Option<Vec<u8>>,
            pair_secret: Option<Vec<u8>>,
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
            peer_request_jws: stored.peer_request_jws,
            peer_pq_signing_key: stored.peer_pq_signing_key,
            pair_secret: stored.pair_secret,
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
        if !crypto::is_pair_id(&self.binding_hash) {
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
        let (purpose, wire_kind) = kind_names(kind)?;
        let jws = link.jws()?;
        let v = messages::normalize(wire_kind, &crypto::verify_connect(purpose, jws)?)?;
        if string(&v, "session_id")? != self.session_id
            || string(&v, "signing_did")? != self.own_did
        {
            return Err(err("invalid_stored_outbox"));
        }
        if kind != LinkKind::ConnectAck && bytes(&v, "agreement_public_key")? != self.own_agreement
        {
            return Err(err("local_identity_mismatch"));
        }
        let active = self.phase == Phase::Active;
        if active != (self.pair_secret.is_some() && self.peer_pq_signing_key.is_some()) {
            return Err(err("invalid_stored_session"));
        }
        if let Some(secret) = &self.pair_secret {
            PairSecret::from_bytes(secret)?;
        }
        if let Some(key) = &self.peer_pq_signing_key {
            pq::validate_pq_signing_key(key)?;
        }
        if (self.phase == Phase::AwaitingInitiatorAck) != self.peer_request_jws.is_some() {
            return Err(err("invalid_stored_session"));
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
                return Err(err("peer_mismatch"));
            }
            crypto::validate_agreement_key(
                self.peer_agreement
                    .as_deref()
                    .ok_or_else(|| err("missing_peer_key"))?,
            )?;
            if let Some(request) = &self.peer_request_jws {
                let r = messages::normalize(
                    "connect_request",
                    &crypto::verify_connect(Purpose::ConnectRequest, request)?,
                )?;
                if string(&r, "signing_did")? != peer
                    || string(&r, "session_id")? != self.session_id
                {
                    return Err(err("invalid_stored_session"));
                }
            }
            if active {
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
