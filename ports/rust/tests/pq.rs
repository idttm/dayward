//! Wire 0.2 primitives: composite signatures, legacy refusal, the PairSecret, X-Wing and carriers.
use dayward::crypto::{self, PairIdentity, Purpose};
use dayward::pq;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn ed_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

#[test]
fn composite_signature_requires_both_halves() {
    let (ed_seed, ml_seed) = ([1u8; 32], [2u8; 32]);
    let (ed_pk, ml_pk) = (ed_public(&ed_seed), pq::mldsa65_public_key(&ml_seed));
    let input = b"header.payload";
    let sig = pq::composite_sign(&ed_seed, &ml_seed, input).unwrap();
    assert_eq!(sig.len(), pq::COMPOSITE_SIGNATURE_BYTES);
    pq::composite_verify(&ed_pk, &ml_pk, input, &sig).unwrap();
    let refused = |s: &[u8]| {
        pq::composite_verify(&ed_pk, &ml_pk, input, s)
            .unwrap_err()
            .0
    };
    // ML-DSA-65 half tampered, Ed25519 half intact.
    let mut ml_bad = sig.clone();
    ml_bad[10] ^= 1;
    assert_eq!(refused(&ml_bad), "signature_verification_failed");
    // Ed25519 half tampered, ML-DSA-65 half intact.
    let mut ed_bad = sig.clone();
    ed_bad[pq::MLDSA65_SIGNATURE_BYTES + 3] ^= 1;
    assert_eq!(refused(&ed_bad), "signature_verification_failed");
    // Either half alone is the wrong length.
    assert_eq!(
        refused(&sig[pq::MLDSA65_SIGNATURE_BYTES..]),
        "invalid_signature_length"
    );
    assert_eq!(
        refused(&sig[..pq::MLDSA65_SIGNATURE_BYTES]),
        "invalid_signature_length"
    );
    // Halves of two different signatures over the same input (each valid alone) still verify
    // only because each half signs M'; a half from another key does not.
    let other = pq::composite_sign(&[9; 32], &ml_seed, input).unwrap();
    let mut mixed = sig[..pq::MLDSA65_SIGNATURE_BYTES].to_vec();
    mixed.extend_from_slice(&other[pq::MLDSA65_SIGNATURE_BYTES..]);
    assert_eq!(refused(&mixed), "signature_verification_failed");
    // Wrong keys: each half binds both public keys through M'.
    let wrong_ml = pq::mldsa65_public_key(&[3; 32]);
    assert!(pq::composite_verify(&ed_pk, &wrong_ml, input, &sig).is_err());
    assert!(pq::composite_verify(&ed_public(&[4; 32]), &ml_pk, input, &sig).is_err());
    // Through the JWS layer: the composite purposes demand the pinned ML-DSA-65 key.
    let id = PairIdentity::from_secrets(ed_seed, [5; 32], ml_seed, [6; 32]);
    let jws = crypto::jws_sign(Purpose::Mandate, b"{}", &id).unwrap();
    crypto::jws_verify(Purpose::Mandate, &jws, &ed_pk, Some(&ml_pk)).unwrap();
    assert!(crypto::jws_verify(Purpose::Mandate, &jws, &ed_pk, None).is_err());
    assert_eq!(
        crypto::jws_verify(Purpose::Mandate, &jws, &ed_pk, Some(&wrong_ml))
            .unwrap_err()
            .0,
        "signature_verification_failed"
    );
}

#[test]
fn every_legacy_eddsa_header_is_refused_for_every_purpose() {
    let id = PairIdentity::generate().unwrap();
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(id.signing_secret());
    let all = [
        Purpose::Envelope,
        Purpose::Mandate,
        Purpose::ConnectRequest,
        Purpose::ConnectAccept,
        Purpose::ConnectAck,
        Purpose::ConnectAcceptCarrier,
        Purpose::ConnectAckCarrier,
    ];
    for header in crypto::LEGACY_HEADERS {
        let input = format!(
            "{}.{}",
            crypto::b64url_encode(header),
            crypto::b64url_encode(b"{}")
        );
        let sig = key.sign(input.as_bytes()).to_bytes();
        let compact = format!("{input}.{}", crypto::b64url_encode(&sig));
        for purpose in all {
            assert_eq!(
                crypto::jws_verify(
                    purpose,
                    &compact,
                    &id.signing_public(),
                    Some(&id.pq_signing_public())
                )
                .unwrap_err()
                .0,
                "legacy_protocol",
                "{purpose:?}"
            );
        }
    }
    // A wire 0.2 classical header of one purpose is a header error under another.
    let leg1 = crypto::jws_sign(Purpose::ConnectRequest, b"{}", &id).unwrap();
    assert_eq!(
        crypto::jws_verify(Purpose::ConnectAccept, &leg1, &id.signing_public(), None)
            .unwrap_err()
            .0,
        "invalid_header"
    );
}

#[test]
fn pair_secret_known_answer_and_refusals() {
    // PROTOCOL.md §8.9: Z = the RFC 7748 §6.1 shared secret, computed here from its keys.
    let alice = crypto::b64url_decode("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo").unwrap();
    let bob = crypto::b64url_decode("XasIfmJKikt54X-Lg4AO5m87sSkmGLb9HC-LJ_-I4Os").unwrap();
    let alice: [u8; 32] = alice.try_into().unwrap();
    let bob: [u8; 32] = bob.try_into().unwrap();
    let z = crypto::shared_secret(&alice, &crypto::agreement_public(&bob)).unwrap();
    assert_eq!(
        z.as_ref().to_vec(),
        hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    );
    let ss: Vec<u8> = (0x20..=0x3f).collect();
    let pair = "0123456789abcdef".repeat(4);
    let secret =
        pq::derive_pair_secret(z.as_ref(), &ss, &pair, b"dayward-test-transcript").unwrap();
    assert_eq!(
        secret.as_bytes().to_vec(),
        hex("fd86a87dfdd41ea56e23380d9d6e65520a9902b77e38cb51a49067cb0864cfee")
    );
    // Every input is bound.
    for (z2, ss2, pair2, t2) in [
        (
            z.as_ref().to_vec(),
            ss.clone(),
            "1".repeat(64),
            b"dayward-test-transcript".to_vec(),
        ),
        (
            z.as_ref().to_vec(),
            ss.clone(),
            pair.clone(),
            b"dayward-test-transcripT".to_vec(),
        ),
        (
            z.as_ref().to_vec(),
            vec![0x20; 32],
            pair.clone(),
            b"dayward-test-transcript".to_vec(),
        ),
        (
            vec![0x4a; 32],
            ss.clone(),
            pair.clone(),
            b"dayward-test-transcript".to_vec(),
        ),
    ] {
        assert_ne!(
            pq::derive_pair_secret(&z2, &ss2, &pair2, &t2).unwrap(),
            secret
        );
    }
    let refused = |z: &[u8], ss: &[u8]| pq::derive_pair_secret(z, ss, &pair, b"t").unwrap_err().0;
    assert_eq!(refused(&[0; 32], &ss), "degenerate_agreement_key");
    assert_eq!(refused(&z.as_ref()[..31], &ss), "degenerate_agreement_key");
    assert_eq!(refused(z.as_ref(), &ss[..31]), "decapsulation_failed");
}

/// X-Wing key generation rebuilt from its parts with an independent ML-KEM-768
/// implementation: SHAKE256(seed, 96) = d || z || sk_X; pk = ek_M || X25519(sk_X, 9).
fn independent_xwing_public_key(seed: &[u8; 32]) -> Vec<u8> {
    use ml_kem::KeyExport;
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut expanded = [0u8; 96];
    xof.finalize_xof().read(&mut expanded);
    let mlkem_seed = ml_kem::Seed::try_from(&expanded[..64]).unwrap();
    let dk = ml_kem::DecapsulationKey768::from_seed(mlkem_seed);
    let mut pk = dk.encapsulation_key().to_bytes().to_vec();
    let sk_x: [u8; 32] = expanded[64..].try_into().unwrap();
    pk.extend_from_slice(&crypto::agreement_public(&sk_x));
    pk
}

#[test]
fn xwing_keygen_matches_an_independent_ml_kem_and_the_vectors() {
    for seed in [[0u8; 32], [0x42; 32], [0xff; 32]] {
        assert_eq!(
            pq::xwing_public_key(&seed),
            independent_xwing_public_key(&seed)
        );
    }
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Spec/vectors/pq_keys.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut keygen = 0;
    for c in v["cases"].as_array().unwrap() {
        if c["kind"] == "xwing_keygen" {
            let seed: [u8; 32] = hex(c["seed_hex"].as_str().unwrap()).try_into().unwrap();
            let want = hex(c["public_key_hex"].as_str().unwrap());
            assert_eq!(pq::xwing_public_key(&seed), want);
            assert_eq!(independent_xwing_public_key(&seed), want);
            keygen += 1;
        }
    }
    assert_eq!(keygen, 3);
    // Draft-09 Appendix C vector 1 is among them (the seed 7f9c2ba4…).
    assert!(v["cases"].as_array().unwrap().iter().any(|c| c["seed_hex"]
        .as_str()
        .is_some_and(|s| s.starts_with("7f9c2ba4"))));
}

#[test]
fn xwing_round_trip_and_implicit_rejection() {
    let id = PairIdentity::generate().unwrap();
    let (ct, ss) = pq::xwing_encapsulate(&id.kem_public()).unwrap();
    assert_eq!(ct.len(), pq::XWING_CIPHERTEXT_BYTES);
    assert_eq!(id.decapsulate(&ct).unwrap().as_ref(), ss.as_ref());
    let mut garbled = ct.clone();
    garbled[0] ^= 1;
    assert_ne!(id.decapsulate(&garbled).unwrap().as_ref(), ss.as_ref());
    assert_eq!(
        id.decapsulate(&ct[1..]).unwrap_err().0,
        "invalid_kem_ciphertext"
    );
    assert_eq!(
        pq::xwing_encapsulate(&id.kem_public()[1..]).unwrap_err().0,
        "invalid_kem_public_key"
    );
    // PROTOCOL.md §8.9: a low-order X25519 ciphertext part is refused before decapsulating
    // (`decapsulation_failed`) whatever the library does (x-wing 0.1.1 returns a value).
    // All seven u-coordinates, each also with the top bit of byte 31 set.
    let mut p_minus_1 = [0xffu8; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    let (mut p, mut p_plus_1, mut one) = (p_minus_1, p_minus_1, [0u8; 32]);
    p[0] = 0xed;
    p_plus_1[0] = 0xee;
    one[0] = 1;
    let points: [Vec<u8>; 7] = [
        vec![0; 32],
        one.to_vec(),
        hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        p_minus_1.to_vec(),
        p.to_vec(),
        p_plus_1.to_vec(),
    ];
    for point in &points {
        for high_bit in [0u8, 0x80] {
            let mut low_order = ct.clone();
            low_order[pq::XWING_CIPHERTEXT_BYTES - 32..].copy_from_slice(point);
            low_order[pq::XWING_CIPHERTEXT_BYTES - 1] |= high_bit;
            assert!(pq::xwing_ciphertext_has_low_order_x25519_part(&low_order));
            assert_eq!(
                id.decapsulate(&low_order).unwrap_err().0,
                "decapsulation_failed"
            );
        }
    }
    // p+2 is not on the list: an ordinary (if odd) public value decapsulates.
    let mut p_plus_2 = ct.clone();
    p_plus_2[pq::XWING_CIPHERTEXT_BYTES - 32..].copy_from_slice(&p_plus_1);
    p_plus_2[pq::XWING_CIPHERTEXT_BYTES - 32] = 0xef;
    assert!(!pq::xwing_ciphertext_has_low_order_x25519_part(&p_plus_2));
    assert!(id.decapsulate(&p_plus_2).is_ok());
}

#[test]
fn xwing_public_key_modulus_check_is_explicit() {
    // PROTOCOL.md §3.6: every 12-bit coefficient of the first 1152 bytes must be below 3329.
    let id = PairIdentity::generate().unwrap();
    let good = id.kem_public();
    assert!(pq::validate_xwing_public_key(&good).is_ok());
    // Both coefficients of the first byte triple, set to q - 1 (legal) and q (refused).
    for (first, second, ok) in [
        ((3328u16, 0u16), (0u16, 3328u16), true),
        ((3329, 0), (0, 3329), false),
        ((4095, 0), (0, 4095), false),
    ] {
        for (d0, d1) in [first, second] {
            let mut key = good.clone();
            key[0] = (d0 & 0xff) as u8;
            key[1] = ((d0 >> 8) as u8) | (((d1 & 0x0f) as u8) << 4);
            key[2] = (d1 >> 4) as u8;
            assert_eq!(pq::validate_xwing_public_key(&key).is_ok(), ok, "{d0} {d1}");
            if !ok {
                assert_eq!(
                    pq::xwing_encapsulate(&key).unwrap_err().0,
                    "invalid_kem_public_key"
                );
            }
        }
    }
    // The last coefficient of `t` (bytes 1149..1152) is checked too; the 32-byte rho and the
    // X25519 key after it are not coefficients.
    let mut key = good.clone();
    key[1151] = 0xff;
    key[1150] |= 0xf0;
    assert!(pq::validate_xwing_public_key(&key).is_err());
    let mut key = good.clone();
    key[1152..].iter_mut().for_each(|b| *b = 0xff);
    assert!(pq::validate_xwing_public_key(&key).is_ok());
}

#[test]
fn carrier_mailbox_selection_and_reasons() {
    let cap = [7u8; 16];
    let mailbox = pq::carrier_mailbox(&cap).unwrap();
    assert_eq!(mailbox.len(), 64);
    assert_eq!(
        pq::carrier_mailbox(&cap[..15]).unwrap_err().0,
        "invalid_pq_carrier_capability"
    );
    let good = b"carrier".to_vec();
    let hash = pq::carrier_hash(&good);
    assert_eq!(pq::carrier_message_id(&good), pq::hex(&hash));
    let junk = b"junk".to_vec();
    let huge = vec![b'a'; pq::MAX_CARRIER_BYTES + 1];
    assert_eq!(
        pq::select_carrier(&[junk.clone(), good.clone()], &hash).unwrap(),
        1
    );
    assert_eq!(
        pq::select_carrier(&[huge.clone(), good.clone()], &hash).unwrap(),
        1
    );
    let none: [Vec<u8>; 0] = [];
    assert_eq!(
        pq::select_carrier(&none, &hash).unwrap_err().0,
        "carrier_missing"
    );
    assert_eq!(
        pq::select_carrier(&[junk], &hash).unwrap_err().0,
        "carrier_hash_mismatch"
    );
    assert_eq!(
        pq::select_carrier(&[huge], &hash).unwrap_err().0,
        "carrier_too_large"
    );
}
