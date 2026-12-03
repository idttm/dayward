//! One-scan bootstrap wire objects and fail-closed pairing orchestration.
//!
//! The QR is unsigned and its capability is a bearer secret. A name is never an
//! authenticated human identity. Receipt verification is not human consent.
use crate::{crypto, pq, wire, Error, Result};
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
fn sized(v: &Value, k: &str, len: usize, reason: &str) -> Result<Vec<u8>> {
    let b = STANDARD.decode(string(v, k)?).map_err(|_| err(reason))?;
    if b.len() != len {
        return Err(err(reason));
    }
    Ok(b)
}
fn binary(v: &Value, k: &str, reason: &str) -> Result<Vec<u8>> {
    sized(v, k, 32, reason)
}
fn pq_key(v: &Value, k: &str) -> Result<Vec<u8>> {
    let b = sized(v, k, pq::MLDSA65_PUBLIC_KEY_BYTES, "invalid_pq_signing_key")?;
    pq::validate_pq_signing_key(&b)?;
    Ok(b)
}
fn decoded(v: &Value, k: &str) -> Vec<u8> {
    STANDARD
        .decode(v[k].as_str().expect("validated"))
        .expect("validated")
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
            &json!({"capability":cap,"expires_at":date_string(expires)?,"initiator_agreement_public_key":STANDARD.encode(identity.agreement_public()),"initiator_did":identity.did()?,"initiator_display_name":crate::messages::truncate_display_name(name),"initiator_pq_signing_key_commitment":STANDARD.encode(identity.pq_signing_key_commitment()),"session_id":session_id}),
        )
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut invite = Self::from_value(&wire::parse_json(bytes)?)?;
        invite.received_bytes = Some(bytes.to_vec());
        Ok(invite)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        text(string(v, "session_id")?, "invalid_session_id")?;
        crate::messages::validate_display_name(string(v, "initiator_display_name")?)?;
        crypto::did_decode(string(v, "initiator_did")?)?;
        let key = binary(v, "initiator_agreement_public_key", "invalid_agreement_key")?;
        validate_agreement(&key)?;
        let cap = string(v, "capability")?;
        if !hex(cap, 32) {
            return Err(err("invalid_capability_hex_string"));
        }
        // Wire 0.2: required. Absent from a canonical invite is a decode failure
        // (`malformed_payload`); absent from a scanned QR is `legacy_protocol` (`parse_qr`).
        let commitment = binary(
            v,
            "initiator_pq_signing_key_commitment",
            "invalid_pq_signing_key_commitment",
        )?;
        let expiry = wire::parse_timestamp(string(v, "expires_at")?)?;
        Ok(Self {
            value: json!({"capability":cap,"expires_at":date_string(expiry)?,"initiator_agreement_public_key":STANDARD.encode(key),"initiator_did":string(v,"initiator_did")?,"initiator_display_name":string(v,"initiator_display_name")?,"initiator_pq_signing_key_commitment":STANDARD.encode(commitment),"session_id":string(v,"session_id")?}),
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
        let bytes = crypto::b64url_decode(payload)?;
        // A Dayward 0.6 QR has no PQ commitment: refuse it as the older protocol so the
        // user can be told to update, not as garbage.
        let v = wire::parse_json(&bytes)?;
        if v.is_object() && v.get("initiator_pq_signing_key_commitment").is_none() {
            return Err(err("legacy_protocol"));
        }
        Self::parse(&bytes)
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
    /// SHA-256 of the shower's ML-DSA-65 public key (32 bytes).
    pub fn pq_signing_key_commitment(&self) -> Vec<u8> {
        decoded(&self.value, "initiator_pq_signing_key_commitment")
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
        crate::messages::validate_display_name(string(v, "responder_display_name")?)?;
        crypto::did_decode(string(v, "responder_did")?)?;
        let key = binary(v, "responder_agreement_public_key", "invalid_agreement_key")?;
        validate_agreement(&key)?;
        let hash = string(v, "qr_payload_hash")?;
        if !hex(hash, 64) {
            return Err(err("invalid_qr_payload_hash"));
        }
        let tag = binary(v, "key_confirmation", "invalid_key_confirmation")?;
        let kem = sized(
            v,
            "responder_kem_public_key",
            pq::XWING_PUBLIC_KEY_BYTES,
            "invalid_kem_public_key",
        )?;
        pq::validate_xwing_public_key(&kem)?;
        let pq_signing = pq_key(v, "responder_pq_signing_public_key")?;
        Ok(Self {
            value: json!({"session_id":string(v,"session_id")?,"responder_did":string(v,"responder_did")?,"responder_display_name":string(v,"responder_display_name")?,"responder_agreement_public_key":STANDARD.encode(key),"responder_kem_public_key":STANDARD.encode(kem),"responder_pq_signing_public_key":STANDARD.encode(pq_signing),"qr_payload_hash":hash,"key_confirmation":STANDARD.encode(tag)}),
        })
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(&self.value)
    }
    pub fn responder_did(&self) -> &str {
        self.value["responder_did"].as_str().expect("validated")
    }
    pub fn agreement_key(&self) -> Vec<u8> {
        decoded(&self.value, "responder_agreement_public_key")
    }
    /// The scanner's X-Wing public key; the shower encapsulates to it at confirm time.
    pub fn kem_public_key(&self) -> Vec<u8> {
        decoded(&self.value, "responder_kem_public_key")
    }
    /// The scanner's ML-DSA-65 key; the shower pins it.
    pub fn pq_signing_key(&self) -> Vec<u8> {
        decoded(&self.value, "responder_pq_signing_public_key")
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
        let mut value = json!({"session_id":string(v,"session_id")?,kind.field():hash,"key_confirmation":STANDARD.encode(tag)});
        if kind == ReplyKind::Confirm {
            let ct = sized(
                v,
                "kem_ciphertext",
                pq::XWING_CIPHERTEXT_BYTES,
                "invalid_kem_ciphertext",
            )?;
            value["kem_ciphertext"] = Value::String(STANDARD.encode(ct));
        }
        Ok(Self { value })
    }
    /// The confirm's X-Wing ciphertext (`None` for the other kinds).
    pub fn kem_ciphertext(&self) -> Option<Vec<u8>> {
        self.value
            .get("kem_ciphertext")
            .map(|_| decoded(&self.value, "kem_ciphertext"))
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
/// The unsigned first-contact wrapper of EVERY one-scan relay body (TRANSPORT.md §13.10):
/// `{"envelope":{"jws":…},"sender_agreement_public_key":…,"sender_pq_signing_public_key":…}`.
/// Both keys are UNSIGNED and no hash covers them. A successful `open` proves that the
/// agreement key gives the sender's shared secret, not that its bytes are the sender's:
/// X25519 maps some different keys to the same secret. Use the signed
/// `responder_agreement_public_key` of the opened deposit, and refuse the deposit when the
/// two differ, as `Session::lock_deposit` does. The ML-DSA-65 key is checked by the
/// session before it is used: against the QR's commitment (scanner) or the deposit's
/// signed key (shower).
#[derive(Clone, Debug)]
pub struct FirstContact {
    sender_agreement_key: Vec<u8>,
    sender_pq_signing_key: Vec<u8>,
    jws: String,
}
impl FirstContact {
    /// Validate the wrapper's shape. This does not authenticate anything.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let v = wire::parse_json(bytes)?;
        let jws = v
            .get("envelope")
            .and_then(|x| x.get("jws"))
            .and_then(Value::as_str)
            .ok_or_else(|| err("malformed_payload"))?;
        let key = binary(&v, "sender_agreement_public_key", "invalid_agreement_key")?;
        validate_agreement(&key)?;
        let pq_signing = pq_key(&v, "sender_pq_signing_public_key")?;
        Ok(Self {
            sender_agreement_key: key,
            sender_pq_signing_key: pq_signing,
            jws: jws.to_owned(),
        })
    }
    /// Sign and seal `plaintext` to the peer under the X25519 bootstrap key
    /// (PROTOCOL.md §7.2): the PairSecret does not exist yet.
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
            crypto::KeySource::X25519 {
                own_private: identity.agreement_secret(),
                peer_agreement: recipient_agreement_key,
            },
            mailbox_id,
            plaintext,
        )?;
        Ok(Self::wrap(identity, jws))
    }
    /// Wrap an already-signed envelope with the sender's own public keys.
    pub fn wrap(identity: &crypto::PairIdentity, jws: String) -> Self {
        Self {
            sender_agreement_key: identity.agreement_public().to_vec(),
            sender_pq_signing_key: identity.pq_signing_public(),
            jws,
        }
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(
            &json!({"envelope":{"jws":self.jws},"sender_agreement_public_key":STANDARD.encode(&self.sender_agreement_key),"sender_pq_signing_public_key":STANDARD.encode(&self.sender_pq_signing_key)}),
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
    /// The unsigned ML-DSA-65 key carried beside the envelope. Check it (commitment or
    /// pinned key) before trusting anything it verifies.
    pub fn sender_pq_signing_key(&self) -> &[u8] {
        &self.sender_pq_signing_key
    }
    /// The UNAUTHENTICATED `sender_did` of the envelope, read only to choose a verifying key.
    fn claimed_sender(&self) -> Result<String> {
        let payload = crypto::jws_payload_for_purpose(crypto::Purpose::Envelope, &self.jws)?;
        let envelope = wire::parse_json(&payload)?;
        Ok(string(&envelope, "sender_did")?.to_owned())
    }
    /// Authenticate and open a first contact whose sender is unknown (the deposit). Only
    /// enough UNTRUSTED envelope metadata is read to select its Ed25519 key; the composite
    /// signature verifies under that key AND the wrapper's ML-DSA-65 key, and the body is
    /// trusted only after the signature, recipient binding and AEAD all verify. Returns the
    /// plaintext and the authenticated sender DID. It does not decode the plaintext, so
    /// comparing the deposit's own agreement and ML-DSA-65 keys with the wrapper's, and its
    /// `responder_did` with the returned DID, is left to the caller;
    /// `Session::lock_deposit` does all three.
    pub fn open(
        &self,
        recipient_agreement_private: &[u8; 32],
        mailbox_id: &str,
        expected_recipient_did: &str,
    ) -> Result<(Vec<u8>, String)> {
        let sender = self.claimed_sender()?;
        let signing = crypto::did_decode(&sender)?;
        let plaintext = crypto::open_signed(
            &self.jws,
            &signing,
            &self.sender_pq_signing_key,
            crypto::KeySource::X25519 {
                own_private: recipient_agreement_private,
                peer_agreement: &self.sender_agreement_key,
            },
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
/// Past the invite's effective deadline: `expired` (TRANSPORT.md §13.10.5, PROTOCOL.md §8.11).
pub fn check_deadline(deadline: i64, now: i64) -> Result<()> {
    if now > deadline {
        Err(err("expired"))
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
    /// Scanner only: the shower's ML-DSA-65 key, pinned after its commitment check.
    peer_pq_signing_key: Option<Vec<u8>>,
    /// The hybrid PairSecret, set with the confirm (shower: encapsulated; scanner: decapsulated).
    pair_secret: Option<Vec<u8>>,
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
    peer_pq_signing_key: Option<Vec<u8>>,
    pair_secret: Option<Vec<u8>>,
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
            peer_pq_signing_key: r.peer_pq_signing_key,
            pair_secret: r.pair_secret,
        })
    }
    pub fn to_persisted_bytes(&self) -> Result<Vec<u8>> {
        // Private local format, not protocol-wire JSON: null optional state is allowed.
        serde_json::to_vec(self).map_err(|_| err("invalid_persisted_state"))
    }
    fn new(role: Role, invite: Vec<u8>, deadline: i64, own_did: String) -> Self {
        Self {
            role,
            invite,
            deadline,
            own_did,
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
            peer_pq_signing_key: None,
            pair_secret: None,
        }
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
///
/// Every relay body this type emits or accepts is the canonical JSON of a
/// [`FirstContact`] wrapper (wire 0.2).
pub struct Session {
    invite: Invite,
    identity: crypto::PairIdentity,
    role: Role,
}
impl Session {
    /// Scan: build, sign and seal the deposit. Returns the session and the wrapper bytes to
    /// append to the bootstrap mailbox.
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
        let mut value = json!({"session_id":session.invite.session_id(),"responder_did":own_did,"responder_display_name":crate::messages::truncate_display_name(name),"responder_agreement_public_key":STANDARD.encode(session.identity.agreement_public()),"responder_kem_public_key":STANDARD.encode(session.identity.kem_public()),"responder_pq_signing_public_key":STANDARD.encode(session.identity.pq_signing_public()),"qr_payload_hash":session.invite.payload_hash()?,"key_confirmation":STANDARD.encode([0u8;32])});
        let deposit = Deposit::from_value(&value)?;
        let peer_key = session.invite.agreement_key();
        let tag = session
            .transcript(
                &deposit,
                crypto::ConfirmationLeg::OneScanDeposit,
                &session.invite.payload_hash()?,
            )
            .tag(session.x25519(&peer_key))?;
        value["key_confirmation"] = Value::String(STANDARD.encode(tag));
        let deposit = Deposit::from_value(&value)?;
        let bytes = deposit.canonical_bytes()?;
        let contact = FirstContact::seal(
            &session.identity,
            session.invite.initiator_did(),
            &peer_key,
            &session.invite.mailbox_id()?,
            &bytes,
        )?;
        let mut record = SessionRecord::new(
            Role::Scanner,
            session.invite.payload_bytes()?,
            deadline,
            own_did,
        );
        record.deposit_jws = Some(contact.jws().to_owned());
        record.deposit = Some(bytes);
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
            || identity.pq_signing_key_commitment().as_slice() != invite.pq_signing_key_commitment()
        {
            return Err(err("local_identity_mismatch"));
        }
        let deadline = invite.effective_deadline(now, ttl)?;
        let s = Self {
            invite,
            identity,
            role: Role::Shower,
        };
        let r = SessionRecord::new(
            Role::Shower,
            s.invite.payload_bytes()?,
            deadline,
            s.identity.did()?,
        );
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
            || (r.confirm_jws.is_some() != r.pair_secret.is_some())
            || (self.role == Role::Shower && r.peer_pq_signing_key.is_some())
            || (self.role == Role::Scanner
                && r.receipt_jws.is_some()
                && r.peer_pq_signing_key.is_none())
        {
            return Err(err("invalid_persisted_state"));
        }
        if self.role == Role::Shower
            && (self.identity.agreement_public().as_slice() != self.invite.agreement_key()
                || self.identity.pq_signing_key_commitment().as_slice()
                    != self.invite.pq_signing_key_commitment())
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
            if self.identity.agreement_public().as_slice() != local_key
                || (self.role == Role::Scanner
                    && (d.pq_signing_key() != self.identity.pq_signing_public()
                        || d.kem_public_key() != self.identity.kem_public()))
            {
                return Err(err("local_identity_mismatch"));
            }
        }
        self.validate_persisted_crypto(&r)?;
        Ok(r)
    }
    fn validate_persisted_crypto(&self, r: &SessionRecord) -> Result<()> {
        if let Some(pinned) = r.peer_pq_signing_key.as_deref() {
            pq::check_pq_signing_key_commitment(pinned, &self.invite.pq_signing_key_commitment())
                .map_err(|_| err("invalid_persisted_state"))?;
        }
        let secret = r
            .pair_secret
            .as_deref()
            .map(pq::PairSecret::from_bytes)
            .transpose()?;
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
            &d.pq_signing_key(),
            self.x25519(&peer_key),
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
            self.x25519(&peer_key),
            &binary(&d.value, "key_confirmation", "invalid_key_confirmation")?,
        )?;
        let hash = crypto::sha256_hex(jws.as_bytes());
        for (stored, kind) in [
            (&r.receipt_jws, ReplyKind::LockReceipt),
            (&r.confirm_jws, ReplyKind::Confirm),
        ] {
            if let Some(compact) = stored {
                let shower_pq = match self.role {
                    Role::Shower => self.identity.pq_signing_public(),
                    Role::Scanner => r
                        .peer_pq_signing_key
                        .clone()
                        .ok_or_else(|| err("invalid_persisted_state"))?,
                };
                let body = crypto::open_signed(
                    compact,
                    &crypto::did_decode(self.invite.initiator_did())?,
                    &shower_pq,
                    self.x25519(&peer_key),
                    &self.invite.mailbox_id()?,
                    d.responder_did(),
                )?;
                let reply = Reply::parse(kind, &body)?;
                if string(&reply.value, "session_id")? != self.invite.session_id()
                    || string(&reply.value, kind.field())? != hash
                {
                    return Err(err("invalid_persisted_state"));
                }
                let source = match kind {
                    ReplyKind::Confirm => crypto::KeySource::PairSecret(
                        secret
                            .as_ref()
                            .ok_or_else(|| err("invalid_persisted_state"))?,
                    ),
                    _ => self.x25519(&peer_key),
                };
                self.transcript(&d, kind.leg(), &hash).verify(
                    source,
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
    /// The X25519 bootstrap source: this device's agreement key and the peer's.
    fn x25519<'a>(&'a self, peer_key: &'a [u8]) -> crypto::KeySource<'a> {
        crypto::KeySource::X25519 {
            own_private: self.identity.agreement_secret(),
            peer_agreement: peer_key,
        }
    }
    fn peer<'a>(&'a self, d: &'a Deposit) -> (&'a str, Vec<u8>) {
        if self.role == Role::Shower {
            (d.responder_did(), d.agreement_key())
        } else {
            (self.invite.initiator_did(), self.invite.agreement_key())
        }
    }
    /// The PairSecret of this session (PROTOCOL.md §8.9; the ten-field one-scan transcript).
    /// Shower = initiator, scanner = responder.
    fn pair_secret(
        &self,
        d: &Deposit,
        shower_pq_signing_key: &[u8],
        kem_ciphertext: &[u8],
        ss: &[u8],
    ) -> Result<pq::PairSecret> {
        let (_, peer_key) = self.peer(d);
        let z = crypto::shared_secret(self.identity.agreement_secret(), &peer_key)?;
        let parties = pq::PairSecretParties {
            initiator_did: self.invite.initiator_did().into(),
            initiator_agreement_key: self.invite.agreement_key(),
            initiator_pq_signing_key: shower_pq_signing_key.to_vec(),
            responder_did: d.responder_did().into(),
            responder_agreement_key: d.agreement_key(),
            responder_pq_signing_key: d.pq_signing_key(),
            responder_kem_public_key: d.kem_public_key(),
        };
        let transcript = parties.transcript(kem_ciphertext, None)?;
        let pair = crypto::pair_id(self.invite.initiator_did(), d.responder_did())?;
        pq::derive_pair_secret(z.as_ref(), ss, &pair, &transcript)
    }
    /// The scanner's check of a shower message's unsigned ML-DSA-65 key: equal to the pinned
    /// key once there is one, otherwise its SHA-256 equals the QR's commitment.
    fn check_shower_pq_key(&self, r: &SessionRecord, key: &[u8]) -> Result<()> {
        match r.peer_pq_signing_key.as_deref() {
            Some(pinned) if pinned != key => Err(err("pinned_pq_signing_key_mismatch")),
            Some(_) => Ok(()),
            None => {
                pq::check_pq_signing_key_commitment(key, &self.invite.pq_signing_key_commitment())
            }
        }
    }
    fn wrap(&self, jws: &str) -> Result<String> {
        String::from_utf8(FirstContact::wrap(&self.identity, jws.to_owned()).canonical_bytes()?)
            .map_err(|_| err("malformed_payload"))
    }
    /// Build and sign a reply. A confirm also encapsulates to the scanner's X-Wing key and
    /// returns the PairSecret its claim tag is keyed from.
    fn make_reply(
        &self,
        r: &SessionRecord,
        kind: ReplyKind,
    ) -> Result<(String, Option<pq::PairSecret>)> {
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
        let mut value = json!({"session_id":self.invite.session_id(),kind.field():hash});
        let transcript = self.transcript(&d, kind.leg(), &hash);
        let (tag, secret) = if kind == ReplyKind::Confirm {
            let (ct, ss) = pq::xwing_encapsulate(&d.kem_public_key())?;
            let secret =
                self.pair_secret(&d, &self.identity.pq_signing_public(), &ct, ss.as_ref())?;
            value["kem_ciphertext"] = Value::String(STANDARD.encode(&ct));
            (
                transcript.tag(crypto::KeySource::PairSecret(&secret))?,
                Some(secret),
            )
        } else {
            (transcript.tag(self.x25519(&key))?, None)
        };
        value["key_confirmation"] = Value::String(STANDARD.encode(tag));
        let reply = Reply::from_value(kind, &value)?;
        let jws = crypto::seal_signed(
            &self.identity,
            peer,
            self.x25519(&key),
            &self.invite.mailbox_id()?,
            &reply.canonical_bytes()?,
        )?;
        Ok((jws, secret))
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
        let jws = contact.jws();
        let d = Deposit::parse(&plaintext)?;
        // TRANSPORT.md §13.10.3 step 4: the signed deposit's agreement key is the scanner's
        // key from here on and the unsigned wrapper copy must equal it; then the signer and
        // the ML-DSA-65 key; then the session and QR hash gates, the tag last.
        let key = d.agreement_key();
        if contact.sender_agreement_key() != key.as_slice() {
            return Err(err("sender_agreement_key_mismatch"));
        }
        if d.responder_did() != sender {
            return Err(err("responder_did_mismatch"));
        }
        if d.pq_signing_key() != contact.sender_pq_signing_key() {
            return Err(err("pinned_pq_signing_key_mismatch"));
        }
        if string(&d.value, "session_id")? != self.invite.session_id() {
            return Err(err("session_mismatch"));
        }
        if string(&d.value, "qr_payload_hash")? != self.invite.payload_hash()? {
            return Err(err("qr_payload_hash_mismatch"));
        }
        self.transcript(
            &d,
            crypto::ConfirmationLeg::OneScanDeposit,
            &self.invite.payload_hash()?,
        )
        .verify(
            self.x25519(&key),
            &binary(&d.value, "key_confirmation", "invalid_key_confirmation")?,
        )?;
        let mut next = old.clone();
        next.deposit = Some(d.canonical_bytes()?);
        next.deposit_jws = Some(jws.to_owned());
        Self::live(&old, now())?;
        self.save(store, Some(&old), &next)?;
        self.emit_lock_receipt(store, now, emit)
    }
    /// Emit the lock receipt wrapper (persisted before its first send).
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
        // re-sends the identical bytes (same stable message id) instead of minting a fresh
        // nonce that takes another of the mailbox's rows.
        let jws = match old.receipt_jws.clone() {
            Some(jws) => jws,
            None => {
                let (jws, _) = self.make_reply(&old, ReplyKind::LockReceipt)?;
                let mut pending = old.clone();
                pending.receipt_jws = Some(jws.clone());
                self.save(store, Some(&old), &pending)?;
                old = pending;
                jws
            }
        };
        emit(&self.wrap(&jws)?)?;
        Self::live(&old, now())?;
        if old.receipt_ready {
            return Ok(());
        }
        let mut next = old.clone();
        next.receipt_ready = true;
        self.save(store, Some(&old), &next)
    }
    /// Only fully authenticated peer messages can modify receipt/decline/confirm state.
    /// `body` is a relay body: the canonical JSON of a [`FirstContact`] wrapper.
    pub fn receive_reply<S: DurableStore, F: FnMut() -> i64>(
        &self,
        body: impl AsRef<[u8]>,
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
        let contact = FirstContact::parse(body.as_ref())?;
        let secret = self.authenticate_reply(&old, &d, &contact, kind)?;
        let mut next = old.clone();
        if self.role == Role::Scanner && next.peer_pq_signing_key.is_none() {
            next.peer_pq_signing_key = Some(contact.sender_pq_signing_key().to_vec());
        }
        match kind {
            ReplyKind::Confirm => {
                next.peer_confirmed = true;
                next.confirm_jws = Some(contact.jws().to_owned());
                next.pair_secret = secret.map(|s| s.as_bytes().to_vec());
            }
            ReplyKind::Decline => next.declined = true,
            ReplyKind::LockReceipt => {
                next.receipt_ready = true;
                next.receipt_jws = Some(contact.jws().to_owned());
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
        contact: &FirstContact,
        kind: ReplyKind,
    ) -> Result<Option<pq::PairSecret>> {
        let (peer, key) = self.peer(d);
        let peer_pq = contact.sender_pq_signing_key();
        // TRANSPORT.md §13.10.3, in order. (1) The wrapper's ML-DSA-65 key, before verifying
        // or pinning anything.
        match self.role {
            Role::Scanner => self.check_shower_pq_key(record, peer_pq)?,
            Role::Shower => {
                if peer_pq != d.pq_signing_key() {
                    return Err(err("pinned_pq_signing_key_mismatch"));
                }
            }
        }
        // (2) The wrapper's agreement key is cross-checked, never trusted and never ignored:
        // it must equal the QR's key (scanner; the pinned key is the same) or the locked
        // deposit's (shower). The envelope is then opened with that key, not the copy.
        if contact.sender_agreement_key() != key.as_slice() {
            return Err(err("sender_agreement_key_mismatch"));
        }
        // (3) Composite signature and the envelope's own checks.
        let bytes = crypto::open_signed(
            contact.jws(),
            &crypto::did_decode(peer)?,
            peer_pq,
            self.x25519(&key),
            &self.invite.mailbox_id()?,
            &self.identity.did()?,
        )?;
        // (4) Decode as the expected type.
        let r = Reply::parse(kind, &bytes)?;
        let hash = crypto::sha256_hex(
            record
                .deposit_jws
                .as_deref()
                .ok_or_else(|| err("deposit_not_locked"))?
                .as_bytes(),
        );
        // (5) Session, (6) the deposit hash, both before (7) the tag: a wrong deposit reports
        // as a hash mismatch, not as a key-confirmation failure.
        if string(&r.value, "session_id")? != self.invite.session_id() {
            return Err(err("session_mismatch"));
        }
        if string(&r.value, kind.field())? != hash {
            return Err(err("deposit_hash_mismatch"));
        }
        let tag = binary(&r.value, "key_confirmation", "invalid_key_confirmation")?;
        let transcript = self.transcript(d, kind.leg(), &hash);
        match r.kem_ciphertext() {
            Some(ct) => {
                let ss = self.identity.decapsulate(&ct)?;
                let secret = self.pair_secret(d, peer_pq, &ct, ss.as_ref())?;
                transcript.verify(crypto::KeySource::PairSecret(&secret), &tag)?;
                Ok(Some(secret))
            }
            None => {
                transcript.verify(self.x25519(&key), &tag)?;
                Ok(None)
            }
        }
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
                .tag(self.x25519(&key))?,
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
    /// Decline and return the wrapper body to append.
    pub fn decline<S: DurableStore>(&self, store: &mut S, now: i64) -> Result<String> {
        let old = self.record(store)?;
        Self::live(&old, now)?;
        let (jws, _) = self.make_reply(&old, ReplyKind::Decline)?;
        let mut next = old.clone();
        next.declined = true;
        self.save(store, Some(&old), &next)?;
        self.wrap(&jws)
    }
    /// Prepare a durable outbox entry before sending: encapsulate to the scanner's X-Wing
    /// key, derive and store the PairSecret, sign the confirm. Repeated calls return the
    /// identical wrapper body, including across process restarts. This is not an append
    /// acknowledgement and does not by itself permit activation.
    pub fn confirmation<S: DurableStore>(&self, store: &mut S, now: i64) -> Result<String> {
        let old = self.record(store)?;
        check_deadline(old.deadline, now)?;
        if old.declined {
            return Err(err("pairing_declined"));
        }
        if self.role != Role::Shower || !old.human_approved || !old.receipt_ready {
            return Err(err("human_approval_required"));
        }
        if let Some(jws) = old.confirm_jws.as_deref() {
            return self.wrap(jws);
        }
        let (jws, secret) = self.make_reply(&old, ReplyKind::Confirm)?;
        let secret = secret.ok_or_else(|| err("key_derivation_failed"))?;
        let mut next = old.clone();
        next.confirm_jws = Some(jws.clone());
        next.pair_secret = Some(secret.as_bytes().to_vec());
        self.save(store, Some(&old), &next)?;
        self.wrap(&jws)
    }
    /// Append the durable outbox. The transport should use a stable message ID
    /// (for example SHA256 of the body) so a crash after append can be retried idempotently.
    /// Failed/uncertain append leaves the exact same bytes queued, never activates.
    pub fn emit_confirmation<S: DurableStore, F: FnMut() -> i64, E: FnMut(&str) -> Result<()>>(
        &self,
        store: &mut S,
        mut now: F,
        mut emit: E,
    ) -> Result<()> {
        let body = self.confirmation(store, now())?;
        let old = self.record(store)?;
        check_deadline(old.deadline, now())?;
        if old.declined {
            return Err(err("pairing_declined"));
        }
        emit(&body)?;
        check_deadline(old.deadline, now())?;
        let mut next = old.clone();
        next.confirm_emitted = true;
        self.save(store, Some(&old), &next)
    }
    /// The caller must fetch the mailbox immediately before invoking this method and
    /// pass every candidate body (wrapper JSON) through the fetch callback, not a cached
    /// page. Invalid/unrelated candidates are ignored; local storage/network errors fail
    /// closed; absence is never interpreted as peer approval. Clock is reread just
    /// before the durable state transition. A peer may veto only before this check.
    pub fn activate<S: DurableStore, F: FnMut() -> i64, P: FnMut() -> Result<Vec<String>>>(
        &self,
        store: &mut S,
        mut fetch_peer_declines: P,
        mut now: F,
    ) -> Result<String> {
        let peer_declines = fetch_peer_declines()?;
        for body in &peer_declines {
            let old = self.record(store)?;
            Self::live(&old, now())?;
            let deposit = Deposit::parse(
                old.deposit
                    .as_deref()
                    .ok_or_else(|| err("deposit_not_locked"))?,
            )?;
            let Ok(contact) = FirstContact::parse(body.as_bytes()) else {
                continue;
            };
            if self
                .authenticate_reply(&old, &deposit, &contact, ReplyKind::Decline)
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
        if old.pair_secret.is_none() {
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
    peer_pq_signing_key: Vec<u8>,
    pair_secret: pq::PairSecret,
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
    /// The peer's pinned ML-DSA-65 key.
    pub fn peer_pq_signing_key(&self) -> &[u8] {
        &self.peer_pq_signing_key
    }
    /// The pair's hybrid secret: envelope keys and the mailbox address derive from it.
    pub fn pair_secret(&self) -> &pq::PairSecret {
        &self.pair_secret
    }
    /// The long-term mailbox address (TRANSPORT.md §13.11).
    pub fn mailbox_address(&self) -> Result<String> {
        self.pair_secret.mailbox_address(&self.pair_id)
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
        let peer_pq_signing_key = match self.role {
            Role::Shower => d.pq_signing_key(),
            Role::Scanner => r
                .peer_pq_signing_key
                .clone()
                .ok_or_else(|| err("pair_not_active"))?,
        };
        let pair_secret = pq::PairSecret::from_bytes(
            r.pair_secret
                .as_deref()
                .ok_or_else(|| err("pair_not_active"))?,
        )?;
        Ok(ActivePair {
            pair_id: crypto::pair_id(self.invite.initiator_did(), d.responder_did())?,
            own_did: self.identity.did()?,
            own_agreement: self.identity.agreement_public(),
            peer_did: peer.into(),
            peer_agreement: key.try_into().map_err(|_| err("invalid_agreement_key"))?,
            peer_pq_signing_key,
            pair_secret,
        })
    }
}
