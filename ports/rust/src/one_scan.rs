//! One-scan bootstrap wire objects and fail-closed pairing orchestration.
//!
//! The QR is unsigned and its capability is a bearer secret. A name is never an
//! authenticated human identity. Receipt verification is not human consent.
use crate::{crypto, wire, Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

fn err(s: &str) -> Error {
    Error(s.into())
}
fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| err("malformed_payload"))
}
fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn text(s: &str, reason: &str) -> Result<()> {
    let trim = |c: char| matches!(c as u32, 0x09..=0x0d|0x20|0x85|0xa0|0x1680|0x2000..=0x200b|0x2028|0x2029|0x202f|0x205f|0x3000);
    if s.trim_matches(trim).is_empty() || s.chars().count()>256 || s.chars().any(|c| matches!(c as u32,0..=0x1f|0x7f|0x61c|0x200e|0x200f|0x202a..=0x202e|0x2066..=0x2069)) {return Err(err(reason));}
    Ok(())
}
fn binary(v: &Value, k: &str, reason: &str) -> Result<Vec<u8>> {
    let b = STANDARD.decode(string(v, k)?).map_err(|_| err(reason))?;
    if b.len() != 32 {
        return Err(err(reason));
    }
    Ok(b)
}
fn date_string(t: i64) -> Result<String> {
    wire::format_timestamp(t).map_err(|_| err("invalid_date"))
}

/// A validated unsigned invitation. Debug intentionally does not expose its bearer capability.
#[derive(Clone)]
pub struct Invite {
    value: Value,
    received_bytes: Option<Vec<u8>>,
}
impl Invite {
    /// Mint a fresh bearer capability for one session using the operating system RNG.
    pub fn generate(
        identity: &crypto::PairIdentity,
        name: &str,
        session_id: &str,
        now: i64,
        ttl: i64,
    ) -> Result<Self> {
        use rand_core::RngCore;
        if ttl <= 0 {
            return Err(err("invalid_ttl"));
        }
        let expires = now.checked_add(ttl).ok_or_else(|| err("invalid_ttl"))?;
        let mut capability = zeroize::Zeroizing::new([0u8; 16]);
        rand_core::OsRng
            .try_fill_bytes(capability.as_mut())
            .map_err(|_| err("randomness_unavailable"))?;
        let cap = capability
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Self::from_value(
            &json!({"capability":cap,"expires_at":date_string(expires)?,"initiator_agreement_public_key":STANDARD.encode(identity.agreement_public()),"initiator_did":identity.did()?,"initiator_display_name":name,"session_id":session_id}),
        )
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut invite = Self::from_value(&wire::parse_json(bytes)?)?;
        invite.received_bytes = Some(bytes.to_vec());
        Ok(invite)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        text(string(v, "session_id")?, "invalid_session_id")?;
        text(string(v, "initiator_display_name")?, "invalid_display_name")?;
        crypto::did_decode(string(v, "initiator_did")?)?;
        let key = binary(v, "initiator_agreement_public_key", "invalid_agreement_key")?;
        validate_agreement(&key)?;
        let cap = string(v, "capability")?;
        if !hex(cap, 32) {
            return Err(err("invalid_capability_hex_string"));
        }
        let expiry = wire::parse_timestamp(string(v, "expires_at")?)?;
        Ok(Self {
            value: json!({"capability":cap,"expires_at":date_string(expiry)?,"initiator_agreement_public_key":STANDARD.encode(key),"initiator_did":string(v,"initiator_did")?,"initiator_display_name":string(v,"initiator_display_name")?,"session_id":string(v,"session_id")?}),
            received_bytes: None,
        })
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(&self.value)
    }
    pub fn qr_text(&self) -> Result<String> {
        Ok(format!(
            "rdv1p:{}",
            crypto::b64url_encode(&self.canonical_bytes()?)
        ))
    }
    pub fn parse_qr(qr: &str) -> Result<Self> {
        let payload = qr
            .strip_prefix("rdv1p:")
            .ok_or_else(|| err("invalid_scheme"))?;
        // Bound on the whole QR text, checked before base64/JSON work.
        if qr.len() > 8192 {
            return Err(err("payload_too_large"));
        }
        Self::parse(&crypto::b64url_decode(payload)?)
    }
    pub fn payload_hash(&self) -> Result<String> {
        Ok(crypto::sha256_hex(&self.payload_bytes()?))
    }
    /// Exact scanned bytes, or canonical bytes for a locally minted invitation.
    /// Kept distinct from canonical re-encoding to bind the actual QR transcript.
    pub fn payload_bytes(&self) -> Result<Vec<u8>> {
        match &self.received_bytes {
            Some(bytes) => Ok(bytes.clone()),
            None => self.canonical_bytes(),
        }
    }
    pub fn mailbox_id(&self) -> Result<String> {
        mailbox_id_from_hex(string(&self.value, "capability")?)
    }
    pub fn session_id(&self) -> &str {
        self.value["session_id"].as_str().expect("validated")
    }
    pub fn initiator_did(&self) -> &str {
        self.value["initiator_did"].as_str().expect("validated")
    }
    pub fn agreement_key(&self) -> Vec<u8> {
        STANDARD
            .decode(
                self.value["initiator_agreement_public_key"]
                    .as_str()
                    .expect("validated"),
            )
            .expect("validated")
    }
    pub fn expiry(&self) -> i64 {
        wire::parse_timestamp(self.value["expires_at"].as_str().expect("validated"))
            .expect("validated")
    }
    /// Caller policy TTL, checked on both sides; never trust the QR's deadline alone.
    pub fn effective_deadline(&self, scan_time: i64, local_ttl_seconds: i64) -> Result<i64> {
        if local_ttl_seconds <= 0 {
            return Err(err("invalid_ttl"));
        }
        let deadline = self.expiry().min(
            scan_time
                .checked_add(local_ttl_seconds)
                .ok_or_else(|| err("invalid_ttl"))?,
        );
        check_deadline(deadline, scan_time)?;
        Ok(deadline)
    }
}
fn validate_agreement(k: &[u8]) -> Result<()> {
    if k.len() != 32 {
        return Err(err("invalid_agreement_key"));
    }
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    if k.iter().rev().cmp(p.iter().rev()) != std::cmp::Ordering::Less {
        return Err(err("invalid_agreement_key"));
    }
    Ok(())
}
pub fn mailbox_id(capability: &[u8]) -> Result<String> {
    if capability.len() != 16 {
        return Err(err("invalid_capability"));
    }
    let mut b = b"rdv-mbox-v1".to_vec();
    b.extend_from_slice(capability);
    Ok(crypto::sha256_hex(&b))
}
pub fn mailbox_id_from_hex(capability: &str) -> Result<String> {
    if !hex(capability, 32) {
        return Err(err("invalid_capability_hex_string"));
    }
    let bytes = (0..16)
        .map(|i| u8::from_str_radix(&capability[i * 2..i * 2 + 2], 16).expect("validated"))
        .collect::<Vec<_>>();
    mailbox_id(&bytes)
}

#[derive(Clone, Debug)]
pub struct Deposit {
    value: Value,
}
impl Deposit {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::from_value(&wire::parse_json(bytes)?)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        text(string(v, "session_id")?, "invalid_session_id")?;
        text(string(v, "responder_display_name")?, "invalid_display_name")?;
        crypto::did_decode(string(v, "responder_did")?)?;
        let key = binary(v, "responder_agreement_public_key", "invalid_agreement_key")?;
        validate_agreement(&key)?;
        let hash = string(v, "qr_payload_hash")?;
        if !hex(hash, 64) {
            return Err(err("invalid_qr_payload_hash"));
        }
        let tag = binary(v, "key_confirmation", "invalid_key_confirmation")?;
        Ok(Self {
            value: json!({"session_id":string(v,"session_id")?,"responder_did":string(v,"responder_did")?,"responder_display_name":string(v,"responder_display_name")?,"responder_agreement_public_key":STANDARD.encode(key),"qr_payload_hash":hash,"key_confirmation":STANDARD.encode(tag)}),
        })
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(&self.value)
    }
    pub fn responder_did(&self) -> &str {
        self.value["responder_did"].as_str().expect("validated")
    }
    pub fn agreement_key(&self) -> Vec<u8> {
        STANDARD
            .decode(
                self.value["responder_agreement_public_key"]
                    .as_str()
                    .expect("validated"),
            )
            .expect("validated")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyKind {
    Confirm,
    Decline,
    LockReceipt,
}
impl ReplyKind {
    fn field(self) -> &'static str {
        match self {
            Self::Confirm => "deposit_hash",
            Self::Decline => "declined_deposit_hash",
            Self::LockReceipt => "accepted_deposit_hash",
        }
    }
    fn leg(self) -> crypto::ConfirmationLeg {
        match self {
            Self::Confirm => crypto::ConfirmationLeg::OneScanClaim,
            Self::Decline => crypto::ConfirmationLeg::OneScanDecline,
            Self::LockReceipt => crypto::ConfirmationLeg::OneScanReceipt,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Reply {
    value: Value,
}
impl Reply {
    pub fn parse(kind: ReplyKind, bytes: &[u8]) -> Result<Self> {
        Self::from_value(kind, &wire::parse_json(bytes)?)
    }
    pub fn from_value(kind: ReplyKind, v: &Value) -> Result<Self> {
        text(string(v, "session_id")?, "invalid_session_id")?;
        let hash = string(v, kind.field())?;
        if !hex(hash, 64) {
            return Err(err("invalid_deposit_hash"));
        }
        // Unknown members are ignored, as in the reference decoder. Distinct
        // required hash fields and the independently verified purpose-specific
        // key-confirmation tag prevent a confirm being accepted as a decline.
        let tag = binary(v, "key_confirmation", "invalid_key_confirmation")?;
        Ok(Self {
            value: json!({"session_id":string(v,"session_id")?,kind.field():hash,"key_confirmation":STANDARD.encode(tag)}),
        })
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(&self.value)
    }
}
/// Hash the exact signed compact JWS, never the unsigned wrapper serialization.
/// This helper does not authenticate the JWS; authenticate before accepting it.
pub fn deposit_binding_hash(wrapper_bytes: &[u8]) -> Result<String> {
    let v = wire::parse_json(wrapper_bytes)?;
    let jws = v
        .get("envelope")
        .and_then(|x| x.get("jws"))
        .and_then(Value::as_str)
        .ok_or_else(|| err("malformed_payload"))?;
    Ok(crypto::sha256_hex(jws.as_bytes()))
}
/// The unsigned first-contact wrapper a scanner appends to the mailbox
/// (TRANSPORT.md §13.10): `{"envelope":{"jws":…},"sender_agreement_public_key":…}`.
/// Its agreement key is UNSIGNED and no hash covers it. A successful `open` proves that
/// the key gives the sender's shared secret, not that its bytes are the sender's: X25519
/// maps some different keys to the same secret. Use the signed
/// `responder_agreement_public_key` of the opened deposit, and refuse the deposit when the
/// two differ, as `Session::lock_deposit` does.
#[derive(Clone, Debug)]
pub struct FirstContact {
    sender_agreement_key: Vec<u8>,
    jws: String,
}
impl FirstContact {
    /// Validate the wrapper's shape. This does not authenticate anything.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let v = wire::parse_json(bytes)?;
        let key = binary(&v, "sender_agreement_public_key", "invalid_agreement_key")?;
        validate_agreement(&key)?;
        let jws = v
            .get("envelope")
            .and_then(|x| x.get("jws"))
            .and_then(Value::as_str)
            .ok_or_else(|| err("malformed_payload"))?;
        Ok(Self {
            sender_agreement_key: key,
            jws: jws.to_owned(),
        })
    }
    /// Sign and seal `plaintext` (a canonical deposit) to the invitation's initiator.
    pub fn seal(
        identity: &crypto::PairIdentity,
        recipient_did: &str,
        recipient_agreement_key: &[u8],
        mailbox_id: &str,
        plaintext: &[u8],
    ) -> Result<Self> {
        let jws = crypto::seal_signed(
            identity,
            recipient_did,
            recipient_agreement_key,
            mailbox_id,
            plaintext,
        )?;
        Ok(Self {
            sender_agreement_key: identity.agreement_public().to_vec(),
            jws,
        })
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(
            &json!({"envelope":{"jws":self.jws},"sender_agreement_public_key":STANDARD.encode(&self.sender_agreement_key)}),
        )
    }
    /// SHA-256 of the exact signed compact JWS: the binding every later leg names.
    pub fn deposit_binding_hash(&self) -> String {
        crypto::sha256_hex(self.jws.as_bytes())
    }
    pub fn jws(&self) -> &str {
        &self.jws
    }
    /// The unsigned key carried beside the envelope. Never store it as the peer's key, not
    /// even after `open`: use the signed key inside the deposit.
    pub fn sender_agreement_key(&self) -> &[u8] {
        &self.sender_agreement_key
    }
    /// Authenticate and open the first contact. The sender is unknown at this point:
    /// only enough UNTRUSTED envelope metadata is read to select its signing key, and
    /// the body is trusted only after the signature, recipient binding and AEAD all
    /// verify. Returns the plaintext and the authenticated sender DID. It does not decode
    /// the plaintext, so comparing the deposit's own agreement key with
    /// `sender_agreement_key`, and its `responder_did` with the returned DID, is left to
    /// the caller; `Session::lock_deposit` does both.
    pub fn open(
        &self,
        recipient_agreement_private: &[u8; 32],
        mailbox_id: &str,
        expected_recipient_did: &str,
    ) -> Result<(Vec<u8>, String)> {
        let parts = self.jws.split('.').collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(err("malformed_jws"));
        }
        if parts[0] != crypto::b64url_encode(crypto::Purpose::Envelope.header()) {
            return Err(err("wrong_purpose"));
        }
        let envelope = wire::parse_json(&crypto::b64url_decode(parts[1])?)?;
        let sender = string(&envelope, "sender_did")?.to_owned();
        let signing = crypto::did_decode(&sender)?;
        let plaintext = crypto::open_signed(
            &self.jws,
            &signing,
            recipient_agreement_private,
            &self.sender_agreement_key,
            mailbox_id,
            expected_recipient_did,
        )?;
        Ok((plaintext, sender))
    }
}
/// Render all 32 bytes as a big-endian integer modulo one million.
/// This low-level primitive is NOT permission to display a code before a receipt.
pub fn check_code_digits(material: &[u8]) -> Result<String> {
    if material.len() != 32 {
        return Err(err("invalid_check_material"));
    }
    let n = material
        .iter()
        .fold(0u32, |n, b| (n * 256 + u32::from(*b)) % 1_000_000);
    Ok(format!("{n:06}"))
}
pub fn check_deadline(deadline: i64, now: i64) -> Result<()> {
    if now > deadline {
        Err(err("invite_expired"))
    } else {
        Ok(())
    }
}

/// Implementations MUST atomically compare-and-swap, durably commit before returning,
/// and isolate records by session ID. A failed commit must return an error, never success.
/// Store identities separately in protected local storage; never log this record.
pub trait DurableStore {
    fn load(&mut self, session_id: &str) -> Result<Option<SessionRecord>>;
    fn compare_and_set(
        &mut self,
        session_id: &str,
        expected: Option<&SessionRecord>,
        next: &SessionRecord,
    ) -> Result<bool>;
}
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionRecord {
    role: Role,
    invite: Vec<u8>,
    deadline: i64,
    own_did: String,
    deposit_jws: Option<String>,
    deposit: Option<Vec<u8>>,
    receipt_ready: bool,
    receipt_jws: Option<String>,
    human_approved: bool,
    peer_confirmed: bool,
    confirm_jws: Option<String>,
    confirm_emitted: bool,
    declined: bool,
    active: bool,
}
// Private decoding DTO. Restore only via the strict, bounded byte entry point.
#[derive(serde::Deserialize)]
struct PersistedSessionRecord {
    role: Role,
    invite: Vec<u8>,
    deadline: i64,
    own_did: String,
    deposit_jws: Option<String>,
    deposit: Option<Vec<u8>>,
    receipt_ready: bool,
    receipt_jws: Option<String>,
    human_approved: bool,
    peer_confirmed: bool,
    confirm_jws: Option<String>,
    confirm_emitted: bool,
    declined: bool,
    active: bool,
}
impl SessionRecord {
    /// Trusted local persistence only, never peer-imported session state.
    pub fn from_persisted_bytes(bytes: &[u8]) -> Result<Self> {
        let v = wire::parse_json(bytes)?;
        let r: PersistedSessionRecord =
            serde_json::from_value(v).map_err(|_| err("invalid_persisted_state"))?;
        Ok(Self {
            role: r.role,
            invite: r.invite,
            deadline: r.deadline,
            own_did: r.own_did,
            deposit_jws: r.deposit_jws,
            deposit: r.deposit,
            receipt_ready: r.receipt_ready,
            receipt_jws: r.receipt_jws,
            human_approved: r.human_approved,
            peer_confirmed: r.peer_confirmed,
            confirm_jws: r.confirm_jws,
            confirm_emitted: r.confirm_emitted,
            declined: r.declined,
            active: r.active,
        })
    }
    pub fn to_persisted_bytes(&self) -> Result<Vec<u8>> {
        // Private local format, not protocol-wire JSON: null optional state is allowed.
        serde_json::to_vec(self).map_err(|_| err("invalid_persisted_state"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Role {
    Shower,
    Scanner,
}
/// A stateful capability whose display and activation APIs consult durable state.
/// The application must supply durable storage and perform its local irreversible effect
/// only after `activate` succeeds. It remains responsible for actual human UI provenance.
pub struct Session {
    invite: Invite,
    identity: crypto::PairIdentity,
    role: Role,
}
impl Session {
    pub fn scanner<S: DurableStore>(
        invite: Invite,
        identity: crypto::PairIdentity,
        name: &str,
        scan_time: i64,
        ttl: i64,
        store: &mut S,
    ) -> Result<(Self, Vec<u8>)> {
        let deadline = invite.effective_deadline(scan_time, ttl)?;
        let session = Self {
            invite,
            identity,
            role: Role::Scanner,
        };
        let own_did = session.identity.did()?;
        let mut value = json!({"session_id":session.invite.session_id(),"responder_did":own_did,"responder_display_name":name,"responder_agreement_public_key":STANDARD.encode(session.identity.agreement_public()),"qr_payload_hash":session.invite.payload_hash()?,"key_confirmation":STANDARD.encode([0u8;32])});
        let deposit = Deposit::from_value(&value)?;
        let tag = session
            .transcript(
                &deposit,
                crypto::ConfirmationLeg::OneScanDeposit,
                &session.invite.payload_hash()?,
            )
            .tag(
                session.identity.agreement_secret(),
                &session.invite.agreement_key(),
            )?;
        value["key_confirmation"] = Value::String(STANDARD.encode(tag));
        let deposit = Deposit::from_value(&value)?;
        let bytes = deposit.canonical_bytes()?;
        let contact = FirstContact::seal(
            &session.identity,
            session.invite.initiator_did(),
            &session.invite.agreement_key(),
            &session.invite.mailbox_id()?,
            &bytes,
        )?;
        let jws = contact.jws().to_owned();
        let record = SessionRecord {
            role: Role::Scanner,
            invite: session.invite.payload_bytes()?,
            deadline,
            own_did,
            deposit_jws: Some(jws.clone()),
            deposit: Some(bytes),
            receipt_ready: false,
            receipt_jws: None,
            human_approved: false,
            peer_confirmed: false,
            confirm_jws: None,
            confirm_emitted: false,
            declined: false,
            active: false,
        };
        session.save(store, None, &record)?;
        Ok((session, contact.canonical_bytes()?))
    }
    pub fn shower<S: DurableStore>(
        invite: Invite,
        identity: crypto::PairIdentity,
        now: i64,
        ttl: i64,
        store: &mut S,
    ) -> Result<Self> {
        if identity.did()? != invite.initiator_did()
            || identity.agreement_public().as_slice() != invite.agreement_key()
        {
            return Err(err("local_identity_mismatch"));
        }
        let deadline = invite.effective_deadline(now, ttl)?;
        let s = Self {
            invite,
            identity,
            role: Role::Shower,
        };
        let r = SessionRecord {
            role: Role::Shower,
            invite: s.invite.payload_bytes()?,
            deadline,
            own_did: s.identity.did()?,
            deposit_jws: None,
            deposit: None,
            receipt_ready: false,
            receipt_jws: None,
            human_approved: false,
            peer_confirmed: false,
            confirm_jws: None,
            confirm_emitted: false,
            declined: false,
            active: false,
        };
        s.save(store, None, &r)?;
        Ok(s)
    }
    /// Resume by revalidating identity and invitation against the committed record.
    /// Receipt state is never converted into human approval on resume.
    pub fn resume<S: DurableStore>(
        invite: Invite,
        identity: crypto::PairIdentity,
        store: &mut S,
    ) -> Result<Self> {
        let r = store
            .load(invite.session_id())?
            .ok_or_else(|| err("missing_session"))?;
        let s = Self {
            invite,
            identity,
            role: r.role,
        };
        s.record(store)?;
        Ok(s)
    }
    /// Restore the exact persisted QR transcript, including noncanonical scanned bytes.
    pub fn resume_from_store<S: DurableStore>(
        session_id: &str,
        identity: crypto::PairIdentity,
        store: &mut S,
    ) -> Result<Self> {
        let record = store
            .load(session_id)?
            .ok_or_else(|| err("missing_session"))?;
        let invite = Invite::parse(&record.invite)?;
        if invite.session_id() != session_id {
            return Err(err("session_mismatch"));
        }
        Self::resume(invite, identity, store)
    }
    fn record<S: DurableStore>(&self, store: &mut S) -> Result<SessionRecord> {
        let r = store
            .load(self.invite.session_id())?
            .ok_or_else(|| err("missing_session"))?;
        if r.invite != self.invite.payload_bytes()?
            || r.own_did != self.identity.did()?
            || r.role != self.role
        {
            return Err(err("local_identity_mismatch"));
        }
        if r.deadline > self.invite.expiry()
            || (r.human_approved && !r.receipt_ready)
            || (r.active && !r.human_approved)
            || (r.confirm_emitted && r.confirm_jws.is_none())
            || (r.active && self.role == Role::Shower && !r.confirm_emitted)
            || (r.receipt_ready && (r.deposit.is_none() || r.receipt_jws.is_none()))
            || (r.peer_confirmed && r.confirm_jws.is_none())
            || (r.deposit.is_some() != r.deposit_jws.is_some())
            || (self.role == Role::Scanner && r.deposit.is_none())
        {
            return Err(err("invalid_persisted_state"));
        }
        if self.role == Role::Shower
            && self.identity.agreement_public().as_slice() != self.invite.agreement_key()
        {
            return Err(err("local_identity_mismatch"));
        }
        if let Some(bytes) = r.deposit.as_deref() {
            let d = Deposit::parse(bytes)?;
            let local_key = if self.role == Role::Scanner {
                d.agreement_key()
            } else {
                self.invite.agreement_key()
            };
            if self.identity.agreement_public().as_slice() != local_key {
                return Err(err("local_identity_mismatch"));
            }
        }
        self.validate_persisted_crypto(&r)?;
        Ok(r)
    }
    fn validate_persisted_crypto(&self, r: &SessionRecord) -> Result<()> {
        let Some(bytes) = r.deposit.as_deref() else {
            return Ok(());
        };
        let d = Deposit::parse(bytes)?;
        if string(&d.value, "session_id")? != self.invite.session_id()
            || string(&d.value, "qr_payload_hash")? != self.invite.payload_hash()?
            || (self.role == Role::Scanner && d.responder_did() != self.identity.did()?)
        {
            return Err(err("invalid_persisted_state"));
        }
        let (_, peer_key) = self.peer(&d);
        let jws = r
            .deposit_jws
            .as_deref()
            .ok_or_else(|| err("invalid_persisted_state"))?;
        let plaintext = crypto::open_signed(
            jws,
            &crypto::did_decode(d.responder_did())?,
            self.identity.agreement_secret(),
            &peer_key,
            &self.invite.mailbox_id()?,
            self.invite.initiator_did(),
        )?;
        if Deposit::parse(&plaintext)?.canonical_bytes()? != d.canonical_bytes()? {
            return Err(err("invalid_persisted_state"));
        }
        self.transcript(
            &d,
            crypto::ConfirmationLeg::OneScanDeposit,
            &self.invite.payload_hash()?,
        )
        .verify(
            self.identity.agreement_secret(),
            &peer_key,
            &binary(&d.value, "key_confirmation", "invalid_key_confirmation")?,
        )?;
        let hash = crypto::sha256_hex(jws.as_bytes());
        for (stored, kind) in [
            (&r.receipt_jws, ReplyKind::LockReceipt),
            (&r.confirm_jws, ReplyKind::Confirm),
        ] {
            if let Some(compact) = stored {
                let body = crypto::open_signed(
                    compact,
                    &crypto::did_decode(self.invite.initiator_did())?,
                    self.identity.agreement_secret(),
                    &peer_key,
                    &self.invite.mailbox_id()?,
                    d.responder_did(),
                )?;
                let reply = Reply::parse(kind, &body)?;
                if string(&reply.value, "session_id")? != self.invite.session_id()
                    || string(&reply.value, kind.field())? != hash
                {
                    return Err(err("invalid_persisted_state"));
                }
                self.transcript(&d, kind.leg(), &hash).verify(
                    self.identity.agreement_secret(),
                    &peer_key,
                    &binary(&reply.value, "key_confirmation", "invalid_key_confirmation")?,
                )?;
            }
        }
        Ok(())
    }
    fn save<S: DurableStore>(
        &self,
        store: &mut S,
        old: Option<&SessionRecord>,
        next: &SessionRecord,
    ) -> Result<()> {
        if !store.compare_and_set(self.invite.session_id(), old, next)? {
            return Err(err("state_conflict"));
        }
        Ok(())
    }
    fn live(r: &SessionRecord, now: i64) -> Result<()> {
        check_deadline(r.deadline, now)?;
        if r.declined {
            return Err(err("pairing_declined"));
        }
        if r.active {
            return Err(err("already_active"));
        }
        Ok(())
    }
    fn transcript(
        &self,
        d: &Deposit,
        leg: crypto::ConfirmationLeg,
        hash: &str,
    ) -> crypto::Transcript {
        crypto::Transcript {
            leg,
            session_id: self.invite.session_id().into(),
            binding_hash: hash.into(),
            initiator_did: self.invite.initiator_did().into(),
            initiator_agreement_key: self.invite.agreement_key(),
            responder_did: d.responder_did().into(),
            responder_agreement_key: d.agreement_key(),
        }
    }
    fn peer<'a>(&'a self, d: &'a Deposit) -> (&'a str, Vec<u8>) {
        if self.role == Role::Shower {
            (d.responder_did(), d.agreement_key())
        } else {
            (self.invite.initiator_did(), self.invite.agreement_key())
        }
    }
    fn make_reply(&self, r: &SessionRecord, kind: ReplyKind) -> Result<String> {
        let d = Deposit::parse(
            r.deposit
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?,
        )?;
        let hash = crypto::sha256_hex(
            r.deposit_jws
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?
                .as_bytes(),
        );
        let (peer, key) = self.peer(&d);
        let tag = self
            .transcript(&d, kind.leg(), &hash)
            .tag(self.identity.agreement_secret(), &key)?;
        let reply = Reply::from_value(
            kind,
            &json!({"session_id":self.invite.session_id(),kind.field():hash,"key_confirmation":STANDARD.encode(tag)}),
        )?;
        crypto::seal_signed(
            &self.identity,
            peer,
            &key,
            &self.invite.mailbox_id()?,
            &reply.canonical_bytes()?,
        )
    }
    /// Authenticate a first contact, atomically lock exactly one deposit, then emit the
    /// receipt. Only after `emit` confirms successful mailbox append may code be shown.
    /// If append fails, the lock remains pinned: call `emit_lock_receipt` to retry, and
    /// it re-sends the exact receipt bytes that were persisted before the first attempt.
    pub fn lock_deposit<S: DurableStore, F: FnMut() -> i64, E: FnMut(&str) -> Result<()>>(
        &self,
        wrapper: &[u8],
        store: &mut S,
        mut now: F,
        emit: E,
    ) -> Result<()> {
        if self.role != Role::Shower {
            return Err(err("wrong_role"));
        }
        let old = self.record(store)?;
        Self::live(&old, now())?;
        if old.deposit.is_some() {
            return Err(err("deposit_already_locked"));
        }
        let contact = FirstContact::parse(wrapper)?;
        let (plaintext, sender) = contact.open(
            self.identity.agreement_secret(),
            &self.invite.mailbox_id()?,
            self.invite.initiator_did(),
        )?;
        let key = contact.sender_agreement_key().to_vec();
        let jws = contact.jws();
        let d = Deposit::parse(&plaintext)?;
        if d.responder_did() != sender
            || d.agreement_key() != key
            || string(&d.value, "session_id")? != self.invite.session_id()
            || string(&d.value, "qr_payload_hash")? != self.invite.payload_hash()?
        {
            return Err(err("deposit_binding_mismatch"));
        }
        self.transcript(
            &d,
            crypto::ConfirmationLeg::OneScanDeposit,
            &self.invite.payload_hash()?,
        )
        .verify(
            self.identity.agreement_secret(),
            &key,
            &binary(&d.value, "key_confirmation", "invalid_key_confirmation")?,
        )?;
        let mut next = old.clone();
        next.deposit = Some(d.canonical_bytes()?);
        next.deposit_jws = Some(jws.to_owned());
        Self::live(&old, now())?;
        self.save(store, Some(&old), &next)?;
        self.emit_lock_receipt(store, now, emit)
    }
    pub fn emit_lock_receipt<S: DurableStore, F: FnMut() -> i64, E: FnMut(&str) -> Result<()>>(
        &self,
        store: &mut S,
        mut now: F,
        mut emit: E,
    ) -> Result<()> {
        if self.role != Role::Shower {
            return Err(err("wrong_role"));
        }
        let mut old = self.record(store)?;
        Self::live(&old, now())?;
        if old.deposit.is_none() {
            return Err(err("deposit_not_locked"));
        }
        // Persist the receipt BEFORE it leaves the device, so a crash after the append
        // re-sends the identical bytes (same stable message id, SHA256(jws)) instead of
        // minting a fresh nonce that takes another of the mailbox's rows.
        let jws = match old.receipt_jws.clone() {
            Some(jws) => jws,
            None => {
                let jws = self.make_reply(&old, ReplyKind::LockReceipt)?;
                let mut pending = old.clone();
                pending.receipt_jws = Some(jws.clone());
                self.save(store, Some(&old), &pending)?;
                old = pending;
                jws
            }
        };
        emit(&jws)?;
        Self::live(&old, now())?;
        if old.receipt_ready {
            return Ok(());
        }
        let mut next = old.clone();
        next.receipt_ready = true;
        self.save(store, Some(&old), &next)
    }
    /// Only fully authenticated peer messages can modify receipt/decline/confirm state.
    pub fn receive_reply<S: DurableStore, F: FnMut() -> i64>(
        &self,
        jws: &str,
        kind: ReplyKind,
        store: &mut S,
        mut now: F,
    ) -> Result<()> {
        let old = self.record(store)?;
        Self::live(&old, now())?;
        if kind != ReplyKind::Decline && self.role != Role::Scanner {
            return Err(err("wrong_role"));
        }
        let d = Deposit::parse(
            old.deposit
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?,
        )?;
        self.authenticate_reply(&old, &d, jws, kind)?;
        let mut next = old.clone();
        match kind {
            ReplyKind::Confirm => {
                next.peer_confirmed = true;
                next.confirm_jws = Some(jws.to_owned());
            }
            ReplyKind::Decline => next.declined = true,
            ReplyKind::LockReceipt => {
                next.receipt_ready = true;
                next.receipt_jws = Some(jws.to_owned());
            }
        };
        Self::live(&old, now())?;
        self.save(store, Some(&old), &next)
    }
    // Pure untrusted-input verification. No storage or clock access is hidden in
    // this method: callers may ignore an invalid candidate without swallowing
    // persistence failures, expired sessions, or unavailable mailbox reads.
    fn authenticate_reply(
        &self,
        record: &SessionRecord,
        d: &Deposit,
        jws: &str,
        kind: ReplyKind,
    ) -> Result<()> {
        let (peer, key) = self.peer(d);
        let bytes = crypto::open_signed(
            jws,
            &crypto::did_decode(peer)?,
            self.identity.agreement_secret(),
            &key,
            &self.invite.mailbox_id()?,
            &self.identity.did()?,
        )?;
        let r = Reply::parse(kind, &bytes)?;
        let hash = crypto::sha256_hex(
            record
                .deposit_jws
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?
                .as_bytes(),
        );
        if string(&r.value, "session_id")? != self.invite.session_id()
            || string(&r.value, kind.field())? != hash
        {
            return Err(err("deposit_binding_mismatch"));
        }
        self.transcript(d, kind.leg(), &hash).verify(
            self.identity.agreement_secret(),
            &key,
            &binary(&r.value, "key_confirmation", "invalid_key_confirmation")?,
        )?;
        Ok(())
    }
    pub fn display_code<S: DurableStore>(&self, store: &mut S, now: i64) -> Result<String> {
        let r = self.record(store)?;
        Self::live(&r, now)?;
        if !r.receipt_ready {
            return Err(err("receipt_required"));
        }
        let d = Deposit::parse(
            r.deposit
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?,
        )?;
        let (_, key) = self.peer(&d);
        check_code_digits(
            &self
                .transcript(
                    &d,
                    crypto::ConfirmationLeg::CheckCode,
                    &self.invite.payload_hash()?,
                )
                .tag(self.identity.agreement_secret(), &key)?,
        )
    }
    /// Call only as a result of an affirmative local human comparison of BOTH screens.
    pub fn approve<S: DurableStore>(&self, store: &mut S, now: i64) -> Result<()> {
        self.display_code(store, now)?;
        let old = self.record(store)?;
        Self::live(&old, now)?;
        let mut next = old.clone();
        next.human_approved = true;
        self.save(store, Some(&old), &next)
    }
    pub fn decline<S: DurableStore>(&self, store: &mut S, now: i64) -> Result<String> {
        let old = self.record(store)?;
        Self::live(&old, now)?;
        let jws = self.make_reply(&old, ReplyKind::Decline)?;
        let mut next = old.clone();
        next.declined = true;
        self.save(store, Some(&old), &next)?;
        Ok(jws)
    }
    /// Prepare a durable outbox entry before sending. Repeated calls return the
    /// identical compact JWS, including across process restarts. This is not an
    /// append acknowledgement and does not by itself permit activation.
    pub fn confirmation<S: DurableStore>(&self, store: &mut S, now: i64) -> Result<String> {
        let old = self.record(store)?;
        check_deadline(old.deadline, now)?;
        if old.declined {
            return Err(err("pairing_declined"));
        }
        if self.role != Role::Shower || !old.human_approved || !old.receipt_ready {
            return Err(err("human_approval_required"));
        }
        if let Some(jws) = old.confirm_jws {
            return Ok(jws);
        }
        let jws = self.make_reply(&old, ReplyKind::Confirm)?;
        let mut next = old.clone();
        next.confirm_jws = Some(jws.clone());
        self.save(store, Some(&old), &next)?;
        Ok(jws)
    }
    /// Append the durable outbox. The transport should use a stable message ID
    /// (for example SHA256(jws)) so a crash after append can be retried idempotently.
    /// Failed/uncertain append leaves the exact same bytes queued, never activates.
    pub fn emit_confirmation<S: DurableStore, F: FnMut() -> i64, E: FnMut(&str) -> Result<()>>(
        &self,
        store: &mut S,
        mut now: F,
        mut emit: E,
    ) -> Result<()> {
        let jws = self.confirmation(store, now())?;
        let old = self.record(store)?;
        check_deadline(old.deadline, now())?;
        if old.declined {
            return Err(err("pairing_declined"));
        }
        emit(&jws)?;
        check_deadline(old.deadline, now())?;
        let mut next = old.clone();
        next.confirm_emitted = true;
        self.save(store, Some(&old), &next)
    }
    /// The caller must fetch the mailbox immediately before invoking this method and
    /// pass every candidate decline through the fetch callback, not a cached page.
    /// Invalid/unrelated candidates are ignored; local storage/network errors fail closed; absence is never interpreted as peer approval. Clock is reread just
    /// before the durable state transition. A peer may veto only before this check.
    pub fn activate<S: DurableStore, F: FnMut() -> i64, P: FnMut() -> Result<Vec<String>>>(
        &self,
        store: &mut S,
        mut fetch_peer_declines: P,
        mut now: F,
    ) -> Result<String> {
        let peer_declines = fetch_peer_declines()?;
        for jws in &peer_declines {
            let old = self.record(store)?;
            Self::live(&old, now())?;
            let deposit = Deposit::parse(
                old.deposit
                    .as_deref()
                    .ok_or_else(|| err("deposit_not_locked"))?,
            )?;
            if self
                .authenticate_reply(&old, &deposit, jws, ReplyKind::Decline)
                .is_err()
            {
                continue;
            }
            let mut next = old.clone();
            next.declined = true;
            Self::live(&old, now())?;
            self.save(store, Some(&old), &next)?;
            return Err(err("pairing_declined"));
        }
        let old = self.record(store)?;
        Self::live(&old, now())?;
        if !old.human_approved || !old.receipt_ready {
            return Err(err("human_approval_required"));
        }
        if self.role == Role::Shower && !old.confirm_emitted {
            return Err(err("confirmation_not_emitted"));
        }
        if self.role == Role::Scanner && !old.peer_confirmed {
            return Err(err("confirmation_required"));
        }
        let d = Deposit::parse(
            old.deposit
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?,
        )?;
        let pair = crypto::pair_id(self.invite.initiator_did(), d.responder_did())?;
        let mut next = old.clone();
        next.active = true;
        Self::live(&old, now())?;
        self.save(store, Some(&old), &next)?;
        Ok(pair)
    }
}

/// An activation proof minted only from this library's durable, active session.
/// Re-check the application's durable relationship status before each side effect.
pub struct ActivePair {
    pair_id: String,
    own_did: String,
    own_agreement: [u8; 32],
    peer_did: String,
    peer_agreement: [u8; 32],
}
impl ActivePair {
    pub fn pair_id(&self) -> &str {
        &self.pair_id
    }
    pub fn own_did(&self) -> &str {
        &self.own_did
    }
    pub fn own_agreement(&self) -> &[u8; 32] {
        &self.own_agreement
    }
    pub fn peer_did(&self) -> &str {
        &self.peer_did
    }
    pub fn peer_agreement(&self) -> &[u8; 32] {
        &self.peer_agreement
    }
}
impl Session {
    pub fn active_pair<S: DurableStore>(&self, store: &mut S) -> Result<ActivePair> {
        let r = self.record(store)?;
        if !r.active
            || r.declined
            || !r.human_approved
            || !r.receipt_ready
            || (self.role == Role::Scanner && !r.peer_confirmed)
        {
            return Err(err("pair_not_active"));
        }
        let d = Deposit::parse(
            r.deposit
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?,
        )?;
        let (peer, key) = self.peer(&d);
        Ok(ActivePair {
            pair_id: crypto::pair_id(self.invite.initiator_did(), d.responder_did())?,
            own_did: self.identity.did()?,
            own_agreement: self.identity.agreement_public(),
            peer_did: peer.into(),
            peer_agreement: key.try_into().map_err(|_| err("invalid_agreement_key"))?,
        })
    }
}
