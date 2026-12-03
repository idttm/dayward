//! Wire 0.2 post-quantum primitives (PROTOCOL.md §3.6, §5.1, §8.9, §8.10; TRANSPORT.md §13.12).
//!
//! ML-DSA-65 (FIPS 204, pure, with a context string) and X-Wing (X25519 + ML-KEM-768,
//! draft-connolly-cfrg-xwing-kem) come from the RustCrypto `ml-dsa` and `x-wing` crates; nothing
//! here hand-rolls a lattice or curve operation. This module adds only Dayward's own
//! constructions on top: the composite message `M'`, the hybrid `PairSecret` and the keys derived
//! from it, and the connect PQ carrier mailbox. Secrets never implement `Debug`.
use crate::crypto::{lp32, sha256_hex};
use crate::{Error, Result};
use hkdf::Hkdf;
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa65};
use sha2::{Digest, Sha256};
use x_wing::{Decapsulate, Decapsulator, Encapsulate, KeyExport};
use zeroize::Zeroizing;

fn err(s: &str) -> Error {
    Error(s.to_owned())
}

/// ML-DSA-65 public key length (FIPS 204).
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;
/// X-Wing encapsulation (public) key length.
pub const XWING_PUBLIC_KEY_BYTES: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing ciphertext length.
pub const XWING_CIPHERTEXT_BYTES: usize = x_wing::CIPHERTEXT_SIZE;
/// `DW-MLDSA65-Ed25519-v1` signature length: ML-DSA-65 (3309) ‖ Ed25519 (64).
pub const COMPOSITE_SIGNATURE_BYTES: usize = MLDSA65_SIGNATURE_BYTES + 64;
/// The composite algorithm name. Dayward's own construction, NOT the IETF JOSE composite draft.
pub const COMPOSITE_ALG: &str = "DW-MLDSA65-Ed25519-v1";
/// The domain label inside `M'` and the FIPS 204 context string of the ML-DSA half.
pub const COMPOSITE_LABEL: &str = "dayward-composite-v1";
/// The salt of every PairSecret-based derivation.
pub const PAIR_SECRET_SALT: &str = "dayward-v2";
/// A PQ carrier body is selected only if it is at most this many bytes (TRANSPORT.md §13.12).
pub const MAX_CARRIER_BYTES: usize = 16_384;
/// The carrier mailbox label (TRANSPORT.md §13.12).
pub const CARRIER_MAILBOX_LABEL: &str = "rdv-pq-carrier-v1";

/// Fail closed if the platform RNG is unavailable instead of panicking inside a library.
pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    use rand_core::{OsRng, RngCore};
    let mut out = [0u8; N];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| err("randomness_unavailable"))?;
    Ok(out)
}

fn mldsa_signing_key(seed: &[u8; 32]) -> ml_dsa::SigningKey<MlDsa65> {
    ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*seed).into())
}

/// FIPS 204 `ML-DSA.KeyGen_internal(ξ)`: the 1952-byte public key of a 32-byte seed.
pub fn mldsa65_public_key(seed: &[u8; 32]) -> Vec<u8> {
    mldsa_signing_key(seed).verifying_key().encode().to_vec()
}

/// A peer's ML-DSA-65 public key: exactly 1952 bytes (`invalid_pq_signing_key`).
pub fn validate_pq_signing_key(bytes: &[u8]) -> Result<()> {
    if bytes.len() != MLDSA65_PUBLIC_KEY_BYTES {
        return Err(err("invalid_pq_signing_key"));
    }
    Ok(())
}

/// SHA-256 of an ML-DSA-65 public key (§3.6). The key must be 1952 bytes.
pub fn pq_signing_key_commitment(public_key: &[u8]) -> Result<[u8; 32]> {
    validate_pq_signing_key(public_key)?;
    Ok(Sha256::digest(public_key).into())
}

/// `pq_signing_key_commitment_mismatch` unless SHA-256(key) equals the commitment.
pub fn check_pq_signing_key_commitment(public_key: &[u8], commitment: &[u8]) -> Result<()> {
    if commitment.len() != 32 {
        return Err(err("invalid_pq_signing_key_commitment"));
    }
    let got = pq_signing_key_commitment(public_key)?;
    // Public values; a plain comparison leaks nothing secret.
    if got.as_slice() != commitment {
        return Err(err("pq_signing_key_commitment_mismatch"));
    }
    Ok(())
}

/// The X-Wing public key of a 32-byte decapsulation seed (draft KeyGen: SHAKE256 expansion).
pub fn xwing_public_key(seed: &[u8; 32]) -> Vec<u8> {
    x_wing::DecapsulationKey::from(*seed)
        .encapsulation_key()
        .to_bytes()
        .to_vec()
}

/// The ML-KEM-768 modulus `q` (FIPS 203).
const MLKEM_Q: u16 = 3329;
/// The encoded `t` vector of an ML-KEM-768 encapsulation key: the first 1152 bytes.
const MLKEM768_T_BYTES: usize = 1152;

/// A peer's X-Wing public key (PROTOCOL.md §3.6): exactly 1216 bytes and its ML-KEM-768 part
/// passes the FIPS 203 §7.2 modulus check (every 12-bit coefficient of the first 1152 bytes is
/// below 3329). The check is explicit, never left to the library: `invalid_kem_public_key`.
pub fn validate_xwing_public_key(bytes: &[u8]) -> Result<()> {
    if bytes.len() != XWING_PUBLIC_KEY_BYTES {
        return Err(err("invalid_kem_public_key"));
    }
    // ByteDecode12: three bytes hold two little-endian 12-bit coefficients.
    let mut reduced = true;
    for chunk in bytes[..MLKEM768_T_BYTES].as_chunks::<3>().0 {
        let (b0, b1, b2) = (
            u16::from(chunk[0]),
            u16::from(chunk[1]),
            u16::from(chunk[2]),
        );
        let d0 = b0 | ((b1 & 0x0f) << 8);
        let d1 = (b1 >> 4) | (b2 << 4);
        reduced &= d0 < MLKEM_Q && d1 < MLKEM_Q;
    }
    if !reduced {
        return Err(err("invalid_kem_public_key"));
    }
    x_wing::EncapsulationKey::try_from(bytes).map_err(|_| err("invalid_kem_public_key"))?;
    Ok(())
}

/// The seven low-order X25519 u-coordinates (PROTOCOL.md §8.9), little-endian, compared with
/// the top bit of byte 31 cleared: 0, 1, the two points of order 8, p-1, p and p+1.
const LOW_ORDER_X25519: [[u8; 32]; 7] = {
    let mut p_minus_1 = [0xff; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    let mut p = p_minus_1;
    p[0] = 0xed;
    let mut p_plus_1 = p_minus_1;
    p_plus_1[0] = 0xee;
    let mut one = [0u8; 32];
    one[0] = 1;
    [
        [0u8; 32],
        one,
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        p_minus_1,
        p,
        p_plus_1,
    ]
};

/// `true` if the X25519 part of an X-Wing ciphertext (`ct_X`, its last 32 bytes) is one of the
/// seven low-order u-coordinates, with the top bit of byte 31 cleared as X25519 clears it.
pub fn xwing_ciphertext_has_low_order_x25519_part(ciphertext: &[u8]) -> bool {
    if ciphertext.len() < 32 {
        return false;
    }
    let mut u = [0u8; 32];
    u.copy_from_slice(&ciphertext[ciphertext.len() - 32..]);
    u[31] &= 0x7f;
    // Public ciphertext bytes; the comparison leaks nothing secret.
    LOW_ORDER_X25519.contains(&u)
}

/// Encapsulate to a peer's 1216-byte X-Wing key: `(ciphertext, shared secret)`.
/// Draws fresh entropy from the platform RNG, so the output is never reproducible.
pub fn xwing_encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    validate_xwing_public_key(public_key)?;
    let ek = x_wing::EncapsulationKey::try_from(public_key)
        .map_err(|_| err("invalid_kem_public_key"))?;
    let (ct, ss) = ek.encapsulate();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.as_slice());
    Ok((ct.to_vec(), out))
}

/// Decapsulate a 1120-byte X-Wing ciphertext with a 32-byte seed. ML-KEM never fails
/// outright for a well-formed but wrong ciphertext (implicit rejection). A low-order X25519
/// part is refused here, before decapsulating (`decapsulation_failed`, PROTOCOL.md §8.9): the
/// RustCrypto `x-wing` 0.1.1 `DecapsulationKey` follows the draft and returns a shared secret
/// built on the all-zero X25519 output for it, so the check cannot be left to the library.
pub fn xwing_decapsulate(seed: &[u8; 32], ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if ciphertext.len() != XWING_CIPHERTEXT_BYTES {
        return Err(err("invalid_kem_ciphertext"));
    }
    if xwing_ciphertext_has_low_order_x25519_part(ciphertext) {
        return Err(err("decapsulation_failed"));
    }
    let ct = x_wing::Ciphertext::try_from(ciphertext).map_err(|_| err("invalid_kem_ciphertext"))?;
    let ss = x_wing::DecapsulationKey::from(*seed).decapsulate(&ct);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.as_slice());
    Ok(out)
}

/// `M' = LP32([UTF8("dayward-composite-v1"), ed25519 public key, ML-DSA-65 public key, signing input])`.
pub fn composite_message(
    ed25519_public: &[u8],
    mldsa_public: &[u8],
    signing_input: &[u8],
) -> Result<Vec<u8>> {
    lp32(&[
        COMPOSITE_LABEL.as_bytes(),
        ed25519_public,
        mldsa_public,
        signing_input,
    ])
}

/// Sign `M'` with both halves: `ML-DSA-65.Sign(ctx = label) ‖ Ed25519.Sign`. Hedged.
pub fn composite_sign(
    ed25519_seed: &[u8; 32],
    mldsa_seed: &[u8; 32],
    signing_input: &[u8],
) -> Result<Vec<u8>> {
    use ed25519_dalek::Signer;
    let ed = ed25519_dalek::SigningKey::from_bytes(ed25519_seed);
    let ml = mldsa_signing_key(mldsa_seed);
    let ml_public = ml.verifying_key().encode();
    let m = composite_message(ed.verifying_key().as_bytes(), &ml_public, signing_input)?;
    let mut rng = ml_dsa::common::getrandom::SysRng;
    let ml_sig = ml
        .expanded_key()
        .sign_randomized(&m, COMPOSITE_LABEL.as_bytes(), &mut rng)
        .map_err(|_| err("randomness_unavailable"))?;
    let mut out = ml_sig.encode().to_vec();
    out.extend_from_slice(&ed.sign(&m).to_bytes());
    debug_assert_eq!(out.len(), COMPOSITE_SIGNATURE_BYTES);
    Ok(out)
}

/// Verify both halves over `M'`; accept only if BOTH verify. The Ed25519 key must already be
/// a validated DID key; the ML-DSA key is the pinned (or carrier-proven) 1952-byte key.
pub fn composite_verify(
    ed25519_public: &[u8; 32],
    mldsa_public: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<()> {
    if signature.len() != COMPOSITE_SIGNATURE_BYTES {
        return Err(err("invalid_signature_length"));
    }
    validate_pq_signing_key(mldsa_public)?;
    let m = composite_message(ed25519_public, mldsa_public, signing_input)?;
    let (ml_sig, ed_sig) = signature.split_at(MLDSA65_SIGNATURE_BYTES);
    let ml_ok = {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(mldsa_public)
            .map_err(|_| err("invalid_pq_signing_key"))?;
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
        match ml_dsa::Signature::<MlDsa65>::try_from(ml_sig) {
            Ok(sig) => vk.verify_with_context(&m, COMPOSITE_LABEL.as_bytes(), &sig),
            Err(_) => false,
        }
    };
    let ed_ok = {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(ed25519_public)
            .map_err(|_| err("invalid_public_key"))?;
        let sig = ed25519_dalek::Signature::from_slice(ed_sig)
            .map_err(|_| err("invalid_signature_length"))?;
        vk.verify_strict(&m, &sig).is_ok()
    };
    if ml_ok & ed_ok {
        Ok(())
    } else {
        Err(err("signature_verification_failed"))
    }
}

/// The hybrid pair secret (§8.9). Zeroized on drop; `Debug` is redacted; no JSON form.
/// Equality is constant-time.
#[derive(Clone)]
pub struct PairSecret(Zeroizing<[u8; 32]>);
impl PartialEq for PairSecret {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.as_ref().ct_eq(other.0.as_ref()).into()
    }
}
impl Eq for PairSecret {}
impl std::fmt::Debug for PairSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairSecret(<redacted>)")
    }
}
impl PairSecret {
    /// The persistence boundary. Exactly 32 bytes (`invalid_pair_secret_length`); 32 zero
    /// bytes are refused (`degenerate_pair_secret`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; 32] = bytes
            .try_into()
            .map_err(|_| err("invalid_pair_secret_length"))?;
        if raw.iter().fold(0u8, |a, b| a | b) == 0 {
            return Err(err("degenerate_pair_secret"));
        }
        Ok(Self(Zeroizing::new(raw)))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    fn expand(&self, info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(PAIR_SECRET_SALT.as_bytes()), self.0.as_ref())
            .expand(info, out.as_mut())
            .map_err(|_| err("key_derivation_failed"))?;
        Ok(out)
    }
    /// The active pair's envelope key (PROTOCOL.md §7.2).
    pub fn envelope_key(&self, pair_id: &str) -> Result<Zeroizing<[u8; 32]>> {
        self.expand(&lp32(&[b"dayward/envelope/v2", pair_id.as_bytes()])?)
    }
    /// `K_conf` of the PairSecret-keyed legs (§8.5.2). The session id is validated by the caller.
    pub fn confirmation_key(&self, session_id: &str) -> Result<Zeroizing<[u8; 32]>> {
        self.expand(&lp32(&[b"dayward/kc/v2", session_id.as_bytes()])?)
    }
    /// The long-term mailbox address (TRANSPORT.md §13.11). The pairId is checked first.
    pub fn mailbox_address(&self, pair_id: &str) -> Result<String> {
        if !crate::crypto::is_pair_id(pair_id) {
            return Err(err("invalid_pair_id"));
        }
        let info = [MAILBOX_ADDRESS_INFO_PREFIX, pair_id].concat();
        let out = self.expand(info.as_bytes())?;
        Ok(hex(out.as_ref()))
    }
}
/// The fixed head of the mailbox address's HKDF info; the pairId follows it unframed.
pub const MAILBOX_ADDRESS_INFO_PREFIX: &str = "dayward/mailbox-address/v2|";

/// [`PairSecret::mailbox_address`] from raw bytes: pairId first, then the secret's length.
pub fn mailbox_address(pair_secret: &[u8], pair_id: &str) -> Result<String> {
    if !crate::crypto::is_pair_id(pair_id) {
        return Err(err("invalid_pair_id"));
    }
    PairSecret::from_bytes(pair_secret)?.mailbox_address(pair_id)
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The two connect carriers' capability and hash, bound into the connect transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectCarrierBinding {
    pub accept_capability: [u8; 16],
    pub accept_hash: [u8; 32],
    pub ack_capability: [u8; 16],
    pub ack_hash: [u8; 32],
}

/// The public parties of a pairing in ROLE order (§8.9). Peer values must come from verified
/// handshake messages, never from unauthenticated metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairSecretParties {
    pub initiator_did: String,
    pub initiator_agreement_key: Vec<u8>,
    pub initiator_pq_signing_key: Vec<u8>,
    pub responder_did: String,
    pub responder_agreement_key: Vec<u8>,
    pub responder_pq_signing_key: Vec<u8>,
    pub responder_kem_public_key: Vec<u8>,
}
impl PairSecretParties {
    fn validate(&self) -> Result<()> {
        crate::crypto::did_decode(&self.initiator_did)?;
        crate::crypto::did_decode(&self.responder_did)?;
        crate::crypto::validate_agreement_key(&self.initiator_agreement_key)?;
        crate::crypto::validate_agreement_key(&self.responder_agreement_key)?;
        validate_pq_signing_key(&self.initiator_pq_signing_key)?;
        validate_pq_signing_key(&self.responder_pq_signing_key)?;
        validate_xwing_public_key(&self.responder_kem_public_key)
    }
    /// The ten-field (one-scan) or fourteen-field (connect, `carriers` given) transcript.
    pub fn transcript(
        &self,
        kem_ciphertext: &[u8],
        carriers: Option<&ConnectCarrierBinding>,
    ) -> Result<Vec<u8>> {
        self.validate()?;
        if kem_ciphertext.len() != XWING_CIPHERTEXT_BYTES {
            return Err(err("invalid_kem_ciphertext"));
        }
        let commitment = pq_signing_key_commitment(&self.initiator_pq_signing_key)?;
        let label: &[u8] = if carriers.is_some() {
            b"dayward/pair-secret-transcript/connect/v2"
        } else {
            b"dayward/pair-secret-transcript/v2"
        };
        let mut fields: Vec<&[u8]> = vec![
            label,
            self.initiator_did.as_bytes(),
            &self.initiator_agreement_key,
            &self.initiator_pq_signing_key,
            &commitment,
            self.responder_did.as_bytes(),
            &self.responder_agreement_key,
            &self.responder_pq_signing_key,
            &self.responder_kem_public_key,
            kem_ciphertext,
        ];
        if let Some(c) = carriers {
            fields.extend_from_slice(&[
                &c.accept_capability,
                &c.accept_hash,
                &c.ack_capability,
                &c.ack_hash,
            ]);
        }
        lp32(&fields)
    }
}

/// The HKDF info of the PairSecret: `LP32(["dayward/pair-secret/v2", pairId, SHA256(transcript)])`.
pub fn pair_secret_info(pair_id: &str, transcript: &[u8]) -> Result<Vec<u8>> {
    lp32(&[
        b"dayward/pair-secret/v2",
        pair_id.as_bytes(),
        &Sha256::digest(transcript),
    ])
}

/// `PairSecret = HKDF-SHA256(IKM = Z ‖ ss, salt "dayward-v2", info)` (§8.9). `Z` must be 32
/// bytes and not all zero (`degenerate_agreement_key`); `ss` must be 32 bytes
/// (`decapsulation_failed`).
pub fn derive_pair_secret(
    z: &[u8],
    ss: &[u8],
    pair_id: &str,
    transcript: &[u8],
) -> Result<PairSecret> {
    if z.len() != 32 || z.iter().fold(0u8, |a, b| a | b) == 0 {
        return Err(err("degenerate_agreement_key"));
    }
    if ss.len() != 32 {
        return Err(err("decapsulation_failed"));
    }
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(z);
    ikm[32..].copy_from_slice(ss);
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(PAIR_SECRET_SALT.as_bytes()), ikm.as_ref())
        .expand(&pair_secret_info(pair_id, transcript)?, out.as_mut())
        .map_err(|_| err("key_derivation_failed"))?;
    PairSecret::from_bytes(out.as_ref())
}

/// The carrier mailbox: `lowercase-hex(SHA-256("rdv-pq-carrier-v1" ‖ capability))`.
pub fn carrier_mailbox(capability: &[u8]) -> Result<String> {
    if capability.len() != 16 {
        return Err(err("invalid_pq_carrier_capability"));
    }
    let mut h = Sha256::new();
    h.update(CARRIER_MAILBOX_LABEL.as_bytes());
    h.update(capability);
    Ok(hex(&h.finalize()))
}

/// SHA-256 of the exact carrier bytes (the UTF-8 compact JWS).
pub fn carrier_hash(carrier: &[u8]) -> [u8; 32] {
    Sha256::digest(carrier).into()
}

/// The relay `messageId` of a carrier: lowercase hex of its hash.
pub fn carrier_message_id(carrier: &[u8]) -> String {
    sha256_hex(carrier)
}

/// Select the body whose SHA-256 equals `expected_hash` (§8.10.3 step 2). Bodies over
/// [`MAX_CARRIER_BYTES`] are skipped unhashed. Empty: `carrier_missing`; none hashed:
/// `carrier_too_large`; none matches: `carrier_hash_mismatch`.
pub fn select_carrier<B: AsRef<[u8]>>(candidates: &[B], expected_hash: &[u8]) -> Result<usize> {
    if candidates.is_empty() {
        return Err(err("carrier_missing"));
    }
    let mut hashed = false;
    for (index, body) in candidates.iter().enumerate() {
        let body = body.as_ref();
        if body.len() > MAX_CARRIER_BYTES {
            continue;
        }
        hashed = true;
        if carrier_hash(body).as_slice() == expected_hash {
            return Ok(index);
        }
    }
    Err(err(if hashed {
        "carrier_hash_mismatch"
    } else {
        "carrier_too_large"
    }))
}
