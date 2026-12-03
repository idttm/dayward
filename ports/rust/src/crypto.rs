//! Dayward cryptographic primitives. Private keys and derived secrets never implement Debug.
//! Callers must supply peer keys from their verified relationship record, not message metadata.
use crate::{Error, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn err(s: &str) -> Error {
    Error(s.to_owned())
}
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    if s.contains('=') {
        return Err(err("unexpected_padding"));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(err("malformed_base64"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| err("malformed_base64"))?;
    if b64url_encode(&bytes) != s {
        return Err(err("malformed_base64"));
    }
    Ok(bytes)
}
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn array32(bytes: &[u8], reason: &str) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| err(reason))
}
fn less_than_p(bytes: &[u8; 32]) -> bool {
    let mut p = [255u8; 32];
    p[0] = 237;
    p[31] = 127;
    bytes.iter().rev().cmp(p.iter().rev()).is_lt()
}
pub fn validate_signing_key(bytes: &[u8]) -> Result<[u8; 32]> {
    let key = array32(bytes, "invalid_key_length")?;
    let mut y = key;
    y[31] &= 127;
    if !less_than_p(&y) {
        return Err(err("non_canonical_public_key"));
    }
    // Explicit blacklist gate, before asking the library to decode the curve point.
    const SMALL: [&str; 5] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let hex: String = y.iter().map(|b| format!("{b:02x}")).collect();
    if SMALL.contains(&hex.as_str()) {
        return Err(err("small_order_public_key"));
    }
    VerifyingKey::from_bytes(&key).map_err(|_| err("invalid_public_key"))?;
    Ok(key)
}
pub fn did_encode(bytes: &[u8]) -> Result<String> {
    let key = validate_signing_key(bytes)?;
    let mut raw = vec![0xed, 1];
    raw.extend_from_slice(&key);
    Ok(format!("did:key:z{}", bs58::encode(raw).into_string()))
}
pub fn did_decode(did: &str) -> Result<[u8; 32]> {
    let tail = did
        .strip_prefix("did:key:")
        .ok_or_else(|| err("missing_prefix"))?;
    let tail = tail
        .strip_prefix('z')
        .ok_or_else(|| err("invalid_multibase"))?;
    if tail.len() > 47 {
        return Err(err("oversized_base58_payload"));
    }
    let raw = bs58::decode(tail)
        .into_vec()
        .map_err(|_| err("invalid_base58"))?;
    if !raw.starts_with(&[0xed, 1]) {
        return Err(err("invalid_multicodec"));
    }
    validate_signing_key(&raw[2..])
}
pub fn validate_agreement_key(bytes: &[u8]) -> Result<()> {
    let key = array32(bytes, "malformed_agreement_key")?;
    if !less_than_p(&key) {
        return Err(err("non_canonical_agreement_key"));
    }
    Ok(())
}
pub fn pair_id(a: &str, b: &str) -> Result<String> {
    did_decode(a).map_err(|_| err("invalid_did"))?;
    did_decode(b).map_err(|_| err("invalid_did"))?;
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    Ok(sha256_hex(format!("{a}|{b}").as_bytes()))
}
/// Secrets are independently generated per relationship, zeroized on drop, and never debug-printed.
/// Wire 0.2: besides the Ed25519 signing seed and the X25519 agreement secret, an identity holds
/// the 32-byte ML-DSA-65 seed ξ and the 32-byte X-Wing decapsulation seed (PROTOCOL.md §3.6).
pub struct PairIdentity {
    signing_seed: Zeroizing<[u8; 32]>,
    agreement_secret: Zeroizing<[u8; 32]>,
    pq_signing_seed: Zeroizing<[u8; 32]>,
    kem_seed: Zeroizing<[u8; 32]>,
}
impl PairIdentity {
    pub fn generate() -> Result<Self> {
        Ok(Self::from_secrets(
            crate::pq::random()?,
            crate::pq::random()?,
            crate::pq::random()?,
            crate::pq::random()?,
        ))
    }
    /// Import an existing persisted pair identity, not a global cross-contact identity.
    pub fn from_secrets(
        signing_seed: [u8; 32],
        agreement_secret: [u8; 32],
        pq_signing_seed: [u8; 32],
        kem_seed: [u8; 32],
    ) -> Self {
        Self {
            signing_seed: Zeroizing::new(signing_seed),
            agreement_secret: Zeroizing::new(agreement_secret),
            pq_signing_seed: Zeroizing::new(pq_signing_seed),
            kem_seed: Zeroizing::new(kem_seed),
        }
    }
    pub fn signing_public(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.signing_seed)
            .verifying_key()
            .to_bytes()
    }
    pub fn agreement_public(&self) -> [u8; 32] {
        agreement_public(&self.agreement_secret)
    }
    /// The 1952-byte ML-DSA-65 public key, advertised only in composite-signed messages.
    pub fn pq_signing_public(&self) -> Vec<u8> {
        crate::pq::mldsa65_public_key(&self.pq_signing_seed)
    }
    /// SHA-256 of [`Self::pq_signing_public`]: what leg 1 and the one-scan QR carry.
    pub fn pq_signing_key_commitment(&self) -> [u8; 32] {
        Sha256::digest(self.pq_signing_public()).into()
    }
    /// The 1216-byte X-Wing public key (the RESPONDER's advertises it; §8.9).
    pub fn kem_public(&self) -> Vec<u8> {
        crate::pq::xwing_public_key(&self.kem_seed)
    }
    pub fn did(&self) -> Result<String> {
        did_encode(&self.signing_public())
    }
    pub fn signing_secret(&self) -> &[u8; 32] {
        &self.signing_seed
    }
    pub fn agreement_secret(&self) -> &[u8; 32] {
        &self.agreement_secret
    }
    pub fn pq_signing_secret(&self) -> &[u8; 32] {
        &self.pq_signing_seed
    }
    pub fn kem_secret(&self) -> &[u8; 32] {
        &self.kem_seed
    }
    /// Decapsulate a ciphertext sent to [`Self::kem_public`].
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        crate::pq::xwing_decapsulate(&self.kem_seed, ciphertext)
    }
}
pub fn agreement_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}
pub fn reject_zero_secret(secret: &[u8; 32]) -> Result<()> {
    if secret.iter().fold(0u8, |a, b| a | b) == 0 {
        return Err(err("degenerate_agreement_key"));
    }
    Ok(())
}
pub fn shared_secret(private: &[u8; 32], peer: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    validate_agreement_key(peer)?;
    let public = x25519_dalek::PublicKey::from(array32(peer, "malformed_agreement_key")?);
    let shared = x25519_dalek::StaticSecret::from(*private).diffie_hellman(&public);
    let bytes = Zeroizing::new(shared.to_bytes());
    reject_zero_secret(&bytes)?;
    Ok(bytes)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Envelope,
    Mandate,
    ConnectRequest,
    ConnectAccept,
    ConnectAck,
    ConnectAcceptCarrier,
    ConnectAckCarrier,
}
impl Purpose {
    /// The seven pinned protected headers (PROTOCOL.md §5.2), compared as bytes.
    pub fn header(self) -> &'static [u8] {
        match self {
            Self::Envelope => br#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-env+jws"}"#,
            Self::Mandate => br#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-mnd+jws"}"#,
            Self::ConnectRequest => br#"{"alg":"EdDSA","typ":"rdv-connect-req-v2+jws"}"#,
            Self::ConnectAccept => br#"{"alg":"EdDSA","typ":"rdv-connect-acc-v2+jws"}"#,
            Self::ConnectAck => br#"{"alg":"EdDSA","typ":"rdv-connect-ack-v2+jws"}"#,
            Self::ConnectAcceptCarrier => {
                br#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-acc-pq+jws"}"#
            }
            Self::ConnectAckCarrier => {
                br#"{"alg":"DW-MLDSA65-Ed25519-v1","typ":"rdv-connect-ack-pq+jws"}"#
            }
        }
    }
    /// Composite `DW-MLDSA65-Ed25519-v1`; false only for the three classical connect LINK legs.
    pub fn is_composite(self) -> bool {
        !matches!(
            self,
            Self::ConnectRequest | Self::ConnectAccept | Self::ConnectAck
        )
    }
    /// The exact decoded signature length this purpose accepts.
    pub fn signature_length(self) -> usize {
        if self.is_composite() {
            crate::pq::COMPOSITE_SIGNATURE_BYTES
        } else {
            64
        }
    }
}
/// The five exact Dayward 0.6 header literals, refused as `legacy_protocol` BEFORE the
/// purpose check so an app can say "the other phone must update" (PROTOCOL.md §5.2).
pub const LEGACY_HEADERS: [&[u8]; 5] = [
    br#"{"alg":"EdDSA","typ":"rdv-env+jws"}"#,
    br#"{"alg":"EdDSA","typ":"rdv-mnd+jws"}"#,
    br#"{"alg":"EdDSA","typ":"rdv-connect-req+jws"}"#,
    br#"{"alg":"EdDSA","typ":"rdv-connect-acc+jws"}"#,
    br#"{"alg":"EdDSA","typ":"rdv-connect-ack+jws"}"#,
];
// Hard allocation bound independent of how this primitive is reached. Link/relay layers apply tighter caps.
const MAX_JWS: usize = 2 * 1024 * 1024;
fn parts(compact: &str) -> Result<[&str; 3]> {
    if compact.len() > MAX_JWS {
        return Err(err("payload_too_large"));
    }
    let mut parts = compact.split('.');
    let p = [
        parts.next().unwrap_or(""),
        parts.next().ok_or_else(|| err("wrong_part_count"))?,
        parts.next().ok_or_else(|| err("wrong_part_count"))?,
    ];
    if parts.next().is_some() {
        return Err(err("wrong_part_count"));
    }
    if p.iter().any(|s| s.is_empty()) {
        return Err(err("malformed_base64"));
    }
    Ok(p)
}
/// Header authentication-domain gate; MUST precede decoding a connect payload to discover its key.
/// Order: shape, legacy header (`legacy_protocol`), pinned header (`invalid_header`), canonical
/// base64url of every segment, then the exact signature length (`invalid_signature_length`).
pub fn jws_payload_for_purpose(purpose: Purpose, compact: &str) -> Result<Vec<u8>> {
    let p = parts(compact)?;
    let header = b64url_decode(p[0])?;
    if LEGACY_HEADERS.contains(&header.as_slice()) {
        return Err(err("legacy_protocol"));
    }
    if header != purpose.header() {
        return Err(err("invalid_header"));
    }
    // Validate all compact segments, including canonical spelling, before exposing payload bytes.
    let payload = b64url_decode(p[1])?;
    let signature = b64url_decode(p[2])?;
    if signature.len() != purpose.signature_length() {
        return Err(err("invalid_signature_length"));
    }
    Ok(payload)
}
/// Sign under `purpose` with the identity's keys: Ed25519 for the three link legs, the
/// composite `DW-MLDSA65-Ed25519-v1` (ML-DSA-65 ‖ Ed25519 over `M'`) for every other purpose.
pub fn jws_sign(purpose: Purpose, payload: &[u8], identity: &PairIdentity) -> Result<String> {
    jws_sign_with_seeds(
        purpose,
        payload,
        identity.signing_secret(),
        Some(identity.pq_signing_secret()),
    )
}
/// [`jws_sign`] from raw seeds. A composite purpose requires the ML-DSA-65 seed.
pub fn jws_sign_with_seeds(
    purpose: Purpose,
    payload: &[u8],
    ed25519_seed: &[u8; 32],
    mldsa_seed: Option<&[u8; 32]>,
) -> Result<String> {
    if payload.is_empty() || payload.len() > 1024 * 1024 {
        return Err(err("payload_too_large"));
    }
    let input = format!(
        "{}.{}",
        b64url_encode(purpose.header()),
        b64url_encode(payload)
    );
    let signature = if purpose.is_composite() {
        let mldsa = mldsa_seed.ok_or_else(|| err("missing_pq_signing_key"))?;
        crate::pq::composite_sign(ed25519_seed, mldsa, input.as_bytes())?
    } else {
        SigningKey::from_bytes(ed25519_seed)
            .sign(input.as_bytes())
            .to_bytes()
            .to_vec()
    };
    Ok(format!("{input}.{}", b64url_encode(&signature)))
}
/// Verify under `purpose`. `public` is the DID's Ed25519 key; `pq_public` is the PINNED (or
/// carrier-proven) ML-DSA-65 key and is required for a composite purpose. Both halves must verify.
pub fn jws_verify(
    purpose: Purpose,
    compact: &str,
    public: &[u8],
    pq_public: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let payload = jws_payload_for_purpose(purpose, compact)?;
    let p = parts(compact)?;
    let signature = b64url_decode(p[2])?;
    let public = validate_signing_key(public)?;
    let input = format!("{}.{}", p[0], p[1]);
    if purpose.is_composite() {
        let pq = pq_public.ok_or_else(|| err("missing_pq_signing_key"))?;
        crate::pq::composite_verify(&public, pq, input.as_bytes(), &signature)?;
    } else {
        let signature =
            Signature::from_slice(&signature).map_err(|_| err("invalid_signature_length"))?;
        let verifying = VerifyingKey::from_bytes(&public).map_err(|_| err("invalid_public_key"))?;
        // Strict verification also refuses weak R points and scalar malleability.
        verifying
            .verify_strict(input.as_bytes(), &signature)
            .map_err(|_| err("signature_verification_failed"))?;
    }
    Ok(payload)
}
/// Verifies a classical connect LINK leg's proof of possession (the DID in the payload signs).
/// Payload shape/freshness/session gates remain caller obligations.
pub fn verify_connect(purpose: Purpose, compact: &str) -> Result<Value> {
    if !matches!(
        purpose,
        Purpose::ConnectRequest | Purpose::ConnectAccept | Purpose::ConnectAck
    ) {
        return Err(err("invalid_header"));
    }
    let bytes = jws_payload_for_purpose(purpose, compact)?;
    let value = crate::wire::parse_json(&bytes)?;
    let did = value
        .get("signing_did")
        .and_then(Value::as_str)
        .ok_or_else(|| err("invalid_signing_did"))?;
    let public = did_decode(did)?;
    jws_verify(purpose, compact, &public, None)?;
    Ok(value)
}
pub fn lp32(fields: &[&[u8]]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for field in fields {
        let n = u32::try_from(field.len()).map_err(|_| err("field_too_large"))?;
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}
/// The X25519 BOOTSTRAP envelope key (PROTOCOL.md §7.2): HKDF-SHA256(X25519, salt
/// "rendezvous-v1", info pairId). Wire 0.2 uses it ONLY for one-scan first contact, before a
/// pair secret exists; an active pair uses [`crate::pq::PairSecret::envelope_key`].
pub fn bootstrap_envelope_key(
    private: &[u8; 32],
    peer: &[u8],
    pair: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let shared = shared_secret(private, peer)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"rendezvous-v1"), shared.as_ref())
        .expand(pair.as_bytes(), out.as_mut())
        .map_err(|_| err("key_derivation_failed"))?;
    Ok(out)
}
pub(crate) fn is_pair_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// Where a symmetric key comes from: an envelope key or a key-confirmation key.
#[derive(Clone, Copy)]
pub enum KeySource<'a> {
    /// An active pair (wire 0.2): the pair's hybrid secret.
    PairSecret(&'a crate::pq::PairSecret),
    /// Raw X25519: own private key and the peer's agreement key (from the verified record).
    /// Envelopes: one-scan first contact only. Key confirmation: the `rdv-kc-v1` legs.
    X25519 {
        own_private: &'a [u8; 32],
        peer_agreement: &'a [u8],
    },
}
/// The envelope key source (an alias, for reading call sites).
pub type EnvelopeKey<'a> = KeySource<'a>;
impl KeySource<'_> {
    /// The envelope key for `pair` (PROTOCOL.md §7.2).
    pub fn derive(&self, pair: &str) -> Result<Zeroizing<[u8; 32]>> {
        match self {
            Self::PairSecret(secret) => secret.envelope_key(pair),
            Self::X25519 {
                own_private,
                peer_agreement,
            } => bootstrap_envelope_key(own_private, peer_agreement, pair),
        }
    }
}
pub fn envelope_aad(sender: &str, recipient: &str) -> Result<Vec<u8>> {
    lp32(&[sender.as_bytes(), recipient.as_bytes()])
}
fn has_disallowed_control(s: &str) -> bool {
    s.chars().any(|c| c < '\u{20}' || c=='\u{7f}' || matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
#[derive(Clone)]
pub struct SealedEnvelope {
    pub sender_did: String,
    pub recipient_did: String,
    pub pair_id: String,
    pub sealed: Vec<u8>,
}
impl SealedEnvelope {
    pub fn validate(&self) -> Result<()> {
        did_decode(&self.sender_did).map_err(|_| err("invalid_sender_did"))?;
        did_decode(&self.recipient_did).map_err(|_| err("invalid_recipient_did"))?;
        if self.pair_id.is_empty() || has_disallowed_control(&self.pair_id) {
            return Err(err("invalid_pair_id"));
        }
        Ok(())
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value = crate::wire::parse_json(bytes)?;
        let field = |k| {
            value
                .get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| err("invalid_envelope"))
        };
        let sealed = STANDARD
            .decode(field("sealed")?)
            .map_err(|_| err("malformed_base64"))?;
        let envelope = Self {
            sender_did: field("sender_did")?.into(),
            recipient_did: field("recipient_did")?.into(),
            pair_id: field("pair_id")?.into(),
            sealed,
        };
        envelope.validate()?;
        Ok(envelope)
    }
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        crate::wire::canonical_json(
            &json!({"sender_did":self.sender_did,"recipient_did":self.recipient_did,"pair_id":self.pair_id,"sealed":STANDARD.encode(&self.sealed)}),
        )
    }
    /// Low-level AEAD operation; this does NOT authenticate sender attribution. Prefer open_signed.
    pub fn open(
        &self,
        key: EnvelopeKey<'_>,
        expected_pair: &str,
        expected_recipient: Option<&str>,
    ) -> Result<Vec<u8>> {
        self.validate()?;
        if self.pair_id != expected_pair {
            return Err(err("pair_id_mismatch"));
        }
        if expected_recipient.is_some_and(|did| did != self.recipient_did) {
            return Err(err("recipient_mismatch"));
        }
        if self.sealed.len() < 28 {
            return Err(err("aead_authentication_failed"));
        }
        let key = key
            .derive(expected_pair)
            .map_err(|_| err("aead_authentication_failed"))?;
        ChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| err("aead_authentication_failed"))?
            .decrypt(
                (&self.sealed[..12]).into(),
                Payload {
                    msg: &self.sealed[12..],
                    aad: &envelope_aad(&self.sender_did, &self.recipient_did)?,
                },
            )
            .map_err(|_| err("aead_authentication_failed"))
    }
}
/// Seal and sign with a CSPRNG nonce. The caller supplies only authenticated relationship keys.
pub fn seal_signed(
    identity: &PairIdentity,
    recipient_did: &str,
    key: EnvelopeKey<'_>,
    pair: &str,
    plaintext: &[u8],
) -> Result<String> {
    let sender_did = identity.did()?;
    did_decode(recipient_did)?;
    if plaintext.len() > 1024 * 1024 {
        return Err(err("payload_too_large"));
    }
    let key = key.derive(pair)?;
    let aad = envelope_aad(&sender_did, recipient_did)?;
    let mut nonce = [0u8; 12];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| err("randomness_unavailable"))?;
    let mut sealed = nonce.to_vec();
    sealed.extend(
        ChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| err("aead_authentication_failed"))?
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| err("aead_authentication_failed"))?,
    );
    let envelope = SealedEnvelope {
        sender_did,
        recipient_did: recipient_did.into(),
        pair_id: pair.into(),
        sealed,
    };
    jws_sign(Purpose::Envelope, &envelope.canonical_json()?, identity)
}
/// Signature and sender binding precede pair/recipient checking and key derivation. The
/// composite signature verifies under the peer DID's Ed25519 key AND the peer's PINNED
/// ML-DSA-65 key. Recipient check is mandatory here.
pub fn open_signed(
    compact: &str,
    peer_signing: &[u8],
    peer_pq_signing: &[u8],
    key: EnvelopeKey<'_>,
    pair: &str,
    own_did: &str,
) -> Result<Vec<u8>> {
    let payload = jws_verify(
        Purpose::Envelope,
        compact,
        peer_signing,
        Some(peer_pq_signing),
    )?;
    let envelope = SealedEnvelope::from_json(&payload)?;
    if envelope.sender_did != did_encode(peer_signing)? {
        return Err(err("sender_mismatch"));
    }
    envelope.open(key, pair, Some(own_did))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationLeg {
    Accept,
    Ack,
    OneScanDeposit,
    OneScanClaim,
    CheckCode,
    OneScanDecline,
    OneScanReceipt,
}
impl ConfirmationLeg {
    pub fn label(self) -> &'static str {
        match self {
            Self::Accept => "rdv-kc-accept-v1",
            Self::Ack => "rdv-kc-ack-v1",
            Self::OneScanDeposit => "rdv-kc-osdep-v1",
            Self::OneScanClaim => "rdv-kc-osclaim-v1",
            Self::CheckCode => "rdv-checkcode-v1",
            Self::OneScanDecline => "rdv-kc-osdecline-v1",
            Self::OneScanReceipt => "rdv-kc-oslockreceipt-v1",
        }
    }
    /// Wire 0.2: leg 3 (`.ack`) and the one-scan claim key from the PairSecret; every other
    /// leg runs before a pair secret exists and stays X25519-keyed (`rdv-kc-v1`, §8.5.2).
    pub fn uses_pair_secret(self) -> bool {
        matches!(self, Self::Ack | Self::OneScanClaim)
    }
    fn binding_reason(self) -> &'static str {
        match self {
            Self::Ack => "invalid_accept_hash",
            _ => "invalid_request_hash",
        }
    }
}
fn valid_session(session: &str) -> bool {
    fn trim(c: char) -> bool {
        matches!(c,'\u{9}'..='\u{d}'|'\u{20}'|'\u{85}'|'\u{a0}'|'\u{1680}'|'\u{2000}'..='\u{200b}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}')
    }
    session.chars().count() <= 256
        && !session.trim_matches(trim).is_empty()
        && !has_disallowed_control(session)
}
/// The X25519 `rdv-kc-v1` confirmation key (leg 2 and the one-scan bootstrap legs).
pub fn confirmation_key(
    private: &[u8; 32],
    peer: &[u8],
    session: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    if !valid_session(session) {
        return Err(err("invalid_session_id"));
    }
    let shared = shared_secret(private, peer)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"rendezvous-connect-confirm-v1"), shared.as_ref())
        .expand(&lp32(&[b"rdv-kc-v1", session.as_bytes()])?, key.as_mut())
        .map_err(|_| err("key_derivation_failed"))?;
    Ok(key)
}
/// The PairSecret-keyed `dayward/kc/v2` confirmation key (leg 3 and the one-scan claim).
pub fn pair_confirmation_key(
    secret: &crate::pq::PairSecret,
    session: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    if !valid_session(session) {
        return Err(err("invalid_session_id"));
    }
    secret.confirmation_key(session)
}
/// Role-keyed transcript. Populate your own slots from your local identity and the peer slots from verified persisted state.
#[derive(Clone, Debug)]
pub struct Transcript {
    pub leg: ConfirmationLeg,
    pub session_id: String,
    pub binding_hash: String,
    pub initiator_did: String,
    pub initiator_agreement_key: Vec<u8>,
    pub responder_did: String,
    pub responder_agreement_key: Vec<u8>,
}
impl Transcript {
    pub fn bytes(&self) -> Result<Vec<u8>> {
        if !valid_session(&self.session_id) {
            return Err(err("invalid_session_id"));
        }
        if !is_pair_id(&self.binding_hash) {
            return Err(err(self.leg.binding_reason()));
        }
        did_decode(&self.initiator_did)?;
        did_decode(&self.responder_did)?;
        validate_agreement_key(&self.initiator_agreement_key)?;
        validate_agreement_key(&self.responder_agreement_key)?;
        lp32(&[
            self.leg.label().as_bytes(),
            self.session_id.as_bytes(),
            self.binding_hash.as_bytes(),
            self.initiator_did.as_bytes(),
            &self.initiator_agreement_key,
            self.responder_did.as_bytes(),
            &self.responder_agreement_key,
        ])
    }
    /// The leg's confirmation key from the matching source; a leg is keyed one way, never both
    /// (`leg_requires_pair_secret`, `leg_requires_agreement_keys`).
    pub fn key(&self, source: KeySource<'_>) -> Result<Zeroizing<[u8; 32]>> {
        match (self.leg.uses_pair_secret(), source) {
            (true, KeySource::PairSecret(secret)) => {
                pair_confirmation_key(secret, &self.session_id)
            }
            (
                false,
                KeySource::X25519 {
                    own_private,
                    peer_agreement,
                },
            ) => confirmation_key(own_private, peer_agreement, &self.session_id),
            (true, _) => Err(err("leg_requires_pair_secret")),
            (false, _) => Err(err("leg_requires_agreement_keys")),
        }
    }
    pub fn tag(&self, source: KeySource<'_>) -> Result<[u8; 32]> {
        let transcript = self.bytes()?;
        let key = self.key(source)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref())
            .map_err(|_| err("key_derivation_failed"))?;
        mac.update(&transcript);
        Ok(mac.finalize().into_bytes().into())
    }
    /// Constant-time tag check: `tag_mismatch`, except the one-scan receipt leg, which
    /// PROTOCOL.md §8.11 names `key_confirmation_mismatch`.
    pub fn verify(&self, source: KeySource<'_>, tag: &[u8]) -> Result<()> {
        let transcript = self.bytes()?;
        let key = self.key(source)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref())
            .map_err(|_| err("key_derivation_failed"))?;
        mac.update(&transcript);
        let reason = if matches!(self.leg, ConfirmationLeg::OneScanReceipt) {
            "key_confirmation_mismatch"
        } else {
            "tag_mismatch"
        };
        mac.verify_slice(tag).map_err(|_| err(reason))
    }
}
