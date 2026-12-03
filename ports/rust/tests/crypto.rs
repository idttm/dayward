use dayward::crypto::*;
use dayward::pq::PairSecret;

fn x25519<'a>(own: &'a PairIdentity, peer: &'a [u8]) -> KeySource<'a> {
    KeySource::X25519 {
        own_private: own.agreement_secret(),
        peer_agreement: peer,
    }
}
#[test]
fn two_thousand_keys_and_masking_traps() {
    for _ in 0..2000 {
        let id = PairIdentity::from_secrets(rand_secret(), rand_secret(), [7; 32], [9; 32]);
        let did = id.did().unwrap();
        assert_eq!(did.len(), 56);
        assert_eq!(did_decode(&did).unwrap(), id.signing_public());
        let key = id.agreement_public();
        validate_agreement_key(&key).unwrap();
        let mut mutant = key;
        mutant[31] |= 128;
        assert!(validate_agreement_key(&mutant).is_err());
    }
    assert!(reject_zero_secret(&[0; 32]).is_err());
}
fn rand_secret() -> [u8; 32] {
    use rand_core::RngCore;
    let mut b = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut b);
    b
}
#[test]
fn signed_envelope_roundtrip_sender_binding_and_nonce_freshness() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let m = PairIdentity::generate().unwrap();
    let pair = pair_id(&a.did().unwrap(), &b.did().unwrap()).unwrap();
    let secret = PairSecret::from_bytes(&[0x42; 32]).unwrap();
    let a_pub = a.agreement_public();
    let b_pub = b.agreement_public();
    for (seal_key, open_key) in [
        (
            KeySource::PairSecret(&secret),
            KeySource::PairSecret(&secret),
        ),
        (x25519(&a, &b_pub), x25519(&b, &a_pub)),
    ] {
        let sealed = seal_signed(&a, &b.did().unwrap(), seal_key, &pair, b"authenticated").unwrap();
        let open = |compact: &str, signer: &PairIdentity, own: &str| {
            open_signed(
                compact,
                &signer.signing_public(),
                &signer.pq_signing_public(),
                open_key,
                &pair,
                own,
            )
        };
        assert_eq!(
            open(&sealed, &a, &b.did().unwrap()).unwrap(),
            b"authenticated"
        );
        assert_ne!(
            sealed,
            seal_signed(&a, &b.did().unwrap(), seal_key, &pair, b"authenticated").unwrap()
        );
        // Re-signed by another identity: the composite signature verifies, the sender does not.
        let raw = jws_verify(
            Purpose::Envelope,
            &sealed,
            &a.signing_public(),
            Some(&a.pq_signing_public()),
        )
        .unwrap();
        let forged = jws_sign(Purpose::Envelope, &raw, &m).unwrap();
        assert_eq!(
            open(&forged, &m, &b.did().unwrap()).unwrap_err().0,
            "sender_mismatch"
        );
        assert_eq!(
            open(&sealed, &a, &m.did().unwrap()).unwrap_err().0,
            "recipient_mismatch"
        );
        // The pinned ML-DSA-65 key must be the sender's.
        assert_eq!(
            open_signed(
                &sealed,
                &a.signing_public(),
                &m.pq_signing_public(),
                open_key,
                &pair,
                &b.did().unwrap()
            )
            .unwrap_err()
            .0,
            "signature_verification_failed"
        );
    }
    // The two key sources never open each other's envelopes.
    let sealed = seal_signed(
        &a,
        &b.did().unwrap(),
        KeySource::PairSecret(&secret),
        &pair,
        b"x",
    )
    .unwrap();
    assert_eq!(
        open_signed(
            &sealed,
            &a.signing_public(),
            &a.pq_signing_public(),
            x25519(&b, &a_pub),
            &pair,
            &b.did().unwrap()
        )
        .unwrap_err()
        .0,
        "aead_authentication_failed"
    );
}
#[test]
fn header_precedes_payload_and_oversized_did() {
    let id = PairIdentity::generate().unwrap();
    let malformed = jws_sign(Purpose::ConnectAccept, b"not JSON", &id).unwrap();
    assert_eq!(
        verify_connect(Purpose::ConnectRequest, &malformed)
            .unwrap_err()
            .0,
        "invalid_header"
    );
    let now = std::time::Instant::now();
    assert_eq!(
        did_decode(&format!("did:key:z{}", "a".repeat(100000)))
            .unwrap_err()
            .0,
        "oversized_base58_payload"
    );
    assert!(now.elapsed().as_secs_f64() < 0.1);
}
#[test]
fn sigma_role_substitution_and_domain_separation() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let m = PairIdentity::generate().unwrap();
    let (a_pub, b_pub) = (a.agreement_public(), b.agreement_public());
    let t = Transcript {
        leg: ConfirmationLeg::Accept,
        session_id: "session".into(),
        binding_hash: "a".repeat(64),
        initiator_did: a.did().unwrap(),
        initiator_agreement_key: a_pub.to_vec(),
        responder_did: b.did().unwrap(),
        responder_agreement_key: b_pub.to_vec(),
    };
    let tag = t.tag(x25519(&b, &a_pub)).unwrap();
    t.verify(x25519(&a, &b_pub), &tag).unwrap();
    let mut forged = t.clone();
    forged.responder_did = m.did().unwrap();
    assert_eq!(
        forged.verify(x25519(&a, &b_pub), &tag).unwrap_err().0,
        "tag_mismatch"
    );
    // Leg 3 is PairSecret-keyed: an agreement-key source is refused, and leg 2 the reverse.
    let secret = PairSecret::from_bytes(&[5; 32]).unwrap();
    let mut ack = t.clone();
    ack.leg = ConfirmationLeg::Ack;
    assert_eq!(
        ack.verify(x25519(&a, &b_pub), &tag).unwrap_err().0,
        "leg_requires_pair_secret"
    );
    assert_eq!(
        t.verify(KeySource::PairSecret(&secret), &tag)
            .unwrap_err()
            .0,
        "leg_requires_agreement_keys"
    );
    let ack_tag = ack.tag(KeySource::PairSecret(&secret)).unwrap();
    ack.verify(KeySource::PairSecret(&secret), &ack_tag)
        .unwrap();
    assert_ne!(ack_tag, tag);
    let other = PairSecret::from_bytes(&[6; 32]).unwrap();
    assert_eq!(
        ack.verify(KeySource::PairSecret(&other), &ack_tag)
            .unwrap_err()
            .0,
        "tag_mismatch"
    );
    assert_ne!(
        confirmation_key(a.agreement_secret(), &b_pub, "session")
            .unwrap()
            .as_ref(),
        bootstrap_envelope_key(a.agreement_secret(), &b_pub, &"a".repeat(64))
            .unwrap()
            .as_ref()
    );
    assert_ne!(
        secret.confirmation_key("session").unwrap().as_ref(),
        secret.envelope_key(&"a".repeat(64)).unwrap().as_ref()
    );
}

#[test]
fn duplicate_json_at_authenticated_boundaries() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let did = a.did().unwrap();
    for payload in [
        format!(r#"{{"signing_did":"{did}","signing_did":"{did}"}}"#),
        format!(r#"{{"signing_did":"{did}","signing_did":"{did}"}}"#),
        format!(r#"{{"signing_did":"{did}","extra":{{"a":1,"a":2}}}}"#),
    ] {
        let compact = jws_sign(Purpose::ConnectRequest, payload.as_bytes(), &a).unwrap();
        assert!(verify_connect(Purpose::ConnectRequest, &compact).is_err());
    }
    let pair = pair_id(&did, &b.did().unwrap()).unwrap();
    let secret = PairSecret::from_bytes(&[3; 32]).unwrap();
    let good = seal_signed(
        &a,
        &b.did().unwrap(),
        KeySource::PairSecret(&secret),
        &pair,
        b"hello",
    )
    .unwrap();
    let raw = String::from_utf8(
        jws_verify(
            Purpose::Envelope,
            &good,
            &a.signing_public(),
            Some(&a.pq_signing_public()),
        )
        .unwrap(),
    )
    .unwrap();
    let duplicate = raw.replacen('{', &format!(r#"{{"sender_did":"{did}","#), 1);
    let compact = jws_sign(Purpose::Envelope, duplicate.as_bytes(), &a).unwrap();
    assert!(open_signed(
        &compact,
        &a.signing_public(),
        &a.pq_signing_public(),
        KeySource::PairSecret(&secret),
        &pair,
        &b.did().unwrap()
    )
    .is_err());
}

#[test]
fn reject_noncanonical_signature_encoding() {
    let identity = PairIdentity::generate().unwrap();
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    // 64 bytes (classical): the last sextet has four zero padding bits; 3373 bytes
    // (composite, 3373 = 3*1124 + 1): the last sextet has four zero padding bits too.
    for purpose in [Purpose::ConnectRequest, Purpose::Envelope] {
        let did = identity.did().unwrap();
        let payload = format!(r#"{{"signing_did":"{did}"}}"#);
        let good = jws_sign(purpose, payload.as_bytes(), &identity).unwrap();
        let last = *good.as_bytes().last().unwrap();
        let index = ALPHABET.iter().position(|b| *b == last).unwrap();
        assert_eq!(index % 16, 0);
        for delta in 1..16 {
            let mut alternate = good.as_bytes().to_vec();
            *alternate.last_mut().unwrap() = ALPHABET[index + delta];
            assert!(jws_verify(
                purpose,
                &String::from_utf8(alternate).unwrap(),
                &identity.signing_public(),
                Some(&identity.pq_signing_public()),
            )
            .is_err());
        }
    }
}

#[test]
fn mailbox_address_from_the_pair_secret_symmetry_and_refusals() {
    let pair = "0123456789abcdef".repeat(4);
    let secret = PairSecret::from_bytes(&[0x11; 32]).unwrap();
    let address = secret.mailbox_address(&pair).unwrap();
    assert_eq!(address.len(), 64);
    assert_eq!(
        dayward::pq::mailbox_address(&[0x11; 32], &pair).unwrap(),
        address
    );
    assert_ne!(address, pair);
    assert_ne!(
        PairSecret::from_bytes(&[0x12; 32])
            .unwrap()
            .mailbox_address(&pair)
            .unwrap(),
        address
    );
    let upper = pair.to_uppercase();
    let newline = format!("{pair}\n");
    for bad in ["", upper.as_str(), &pair[..63], newline.as_str()] {
        assert_eq!(
            secret.mailbox_address(bad).unwrap_err().0,
            "invalid_pair_id"
        );
    }
    assert_eq!(
        PairSecret::from_bytes(&[0; 32]).unwrap_err().0,
        "degenerate_pair_secret"
    );
    assert_eq!(
        PairSecret::from_bytes(&[1; 31]).unwrap_err().0,
        "invalid_pair_secret_length"
    );
}
