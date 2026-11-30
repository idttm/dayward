use dayward::crypto::*;
#[test]
fn two_thousand_keys_and_masking_traps() {
    for _ in 0..2000 {
        let id = PairIdentity::generate().unwrap();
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
#[test]
fn signed_envelope_roundtrip_sender_binding_and_nonce_freshness() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let m = PairIdentity::generate().unwrap();
    let pair = pair_id(&a.did().unwrap(), &b.did().unwrap()).unwrap();
    let sealed = seal_signed(
        &a,
        &b.did().unwrap(),
        &b.agreement_public(),
        &pair,
        b"authenticated",
    )
    .unwrap();
    assert_eq!(
        open_signed(
            &sealed,
            &a.signing_public(),
            b.agreement_secret(),
            &a.agreement_public(),
            &pair,
            &b.did().unwrap()
        )
        .unwrap(),
        b"authenticated"
    );
    assert_ne!(
        sealed,
        seal_signed(
            &a,
            &b.did().unwrap(),
            &b.agreement_public(),
            &pair,
            b"authenticated"
        )
        .unwrap()
    );
    let raw = jws_verify(Purpose::Envelope, &sealed, &a.signing_public()).unwrap();
    let forged = jws_sign(Purpose::Envelope, &raw, m.signing_secret()).unwrap();
    assert_eq!(
        open_signed(
            &forged,
            &m.signing_public(),
            b.agreement_secret(),
            &a.agreement_public(),
            &pair,
            &b.did().unwrap()
        )
        .unwrap_err()
        .0,
        "sender_mismatch"
    );
    assert!(open_signed(
        &sealed,
        &a.signing_public(),
        b.agreement_secret(),
        &a.agreement_public(),
        &pair,
        &m.did().unwrap()
    )
    .is_err());
}
#[test]
fn header_precedes_payload_and_oversized_did() {
    let id = PairIdentity::generate().unwrap();
    let malformed = jws_sign(Purpose::ConnectAccept, b"not JSON", id.signing_secret()).unwrap();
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
    let t = Transcript {
        leg: ConfirmationLeg::Accept,
        session_id: "session".into(),
        binding_hash: "a".repeat(64),
        initiator_did: a.did().unwrap(),
        initiator_agreement_key: a.agreement_public().to_vec(),
        responder_did: b.did().unwrap(),
        responder_agreement_key: b.agreement_public().to_vec(),
    };
    let tag = t.tag(b.agreement_secret(), &a.agreement_public()).unwrap();
    t.verify(a.agreement_secret(), &b.agreement_public(), &tag)
        .unwrap();
    let mut forged = t.clone();
    forged.responder_did = m.did().unwrap();
    assert!(forged
        .verify(a.agreement_secret(), &b.agreement_public(), &tag)
        .is_err());
    let mut other = t.clone();
    other.leg = ConfirmationLeg::Ack;
    assert!(other
        .verify(a.agreement_secret(), &b.agreement_public(), &tag)
        .is_err());
    assert_ne!(
        confirmation_key(a.agreement_secret(), &b.agreement_public(), "session")
            .unwrap()
            .as_ref(),
        envelope_key(a.agreement_secret(), &b.agreement_public(), "session")
            .unwrap()
            .as_ref()
    );
}

#[test]
fn duplicate_json_at_authenticated_boundaries() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let did = a.did().unwrap();
    for payload in [
        format!(r#"{{"signing_did":"{did}","signing_did":"{did}"}}"#),
        format!(r#"{{"signing_did":"{did}","signing_\u0064id":"{did}"}}"#),
        format!(r#"{{"signing_did":"{did}","extra":{{"a":1,"a":2}}}}"#),
    ] {
        let compact = jws_sign(
            Purpose::ConnectRequest,
            payload.as_bytes(),
            a.signing_secret(),
        )
        .unwrap();
        assert!(verify_connect(Purpose::ConnectRequest, &compact).is_err());
    }
    let pair = pair_id(&did, &b.did().unwrap()).unwrap();
    let good = seal_signed(
        &a,
        &b.did().unwrap(),
        &b.agreement_public(),
        &pair,
        b"hello",
    )
    .unwrap();
    let raw = String::from_utf8(jws_verify(Purpose::Envelope, &good, &a.signing_public()).unwrap())
        .unwrap();
    let duplicate = raw.replacen('{', &format!(r#"{{"sender_did":"{did}","#), 1);
    let compact = jws_sign(Purpose::Envelope, duplicate.as_bytes(), a.signing_secret()).unwrap();
    assert!(open_signed(
        &compact,
        &a.signing_public(),
        b.agreement_secret(),
        &a.agreement_public(),
        &pair,
        &b.did().unwrap()
    )
    .is_err());
}

#[test]
fn reject_noncanonical_signature_encoding() {
    let identity = PairIdentity::generate().unwrap();
    let good = jws_sign(Purpose::Envelope, b"payload", identity.signing_secret()).unwrap();
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = *good.as_bytes().last().unwrap();
    let index = ALPHABET.iter().position(|b| *b == last).unwrap();
    // A 64-byte signature's last sextet uses two significant bits, with four zero padding bits.
    assert_eq!(index % 16, 0);
    for delta in 1..16 {
        let mut alternate = good.as_bytes().to_vec();
        *alternate.last_mut().unwrap() = ALPHABET[index + delta];
        assert!(jws_verify(
            Purpose::Envelope,
            &String::from_utf8(alternate).unwrap(),
            &identity.signing_public()
        )
        .is_err());
    }
}

fn key32(b64: &str) -> [u8; 32] {
    b64url_decode(b64).unwrap().try_into().unwrap()
}
#[test]
fn mailbox_address_known_answer_symmetry_and_refusals() {
    // RFC 7748 section 6.1 keys; the answer is pinned independently of the vector file.
    let alice = key32("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo");
    let bob = key32("XasIfmJKikt54X-Lg4AO5m87sSkmGLb9HC-LJ_-I4Os");
    let pair = "0123456789abcdef".repeat(4);
    let answer = "f9210a2fb18315868350c6f8ee555e30e8253908b368ed472b36a12a49dda7f7";
    let from_alice = mailbox_address(&alice, &agreement_public(&bob), &pair).unwrap();
    let from_bob = mailbox_address(&bob, &agreement_public(&alice), &pair).unwrap();
    assert_eq!(from_alice, answer);
    assert_eq!(from_bob, answer);
    for _ in 0..8 {
        let a = PairIdentity::generate().unwrap();
        let b = PairIdentity::generate().unwrap();
        let p = pair_id(&a.did().unwrap(), &b.did().unwrap()).unwrap();
        let x = mailbox_address(a.agreement_secret(), &b.agreement_public(), &p).unwrap();
        let y = mailbox_address(b.agreement_secret(), &a.agreement_public(), &p).unwrap();
        assert_eq!(x, y);
        assert_ne!(x, p);
    }
    let zero = [0u8; 32];
    let upper = pair.to_uppercase();
    let newline = format!("{pair}\n");
    for bad in ["", upper.as_str(), &pair[..63], newline.as_str()] {
        let refused = mailbox_address(&alice, &zero, bad).unwrap_err();
        assert_eq!(refused.0, "invalid_pair_id");
    }
    let degenerate = mailbox_address(&alice, &zero, &pair).unwrap_err();
    assert_eq!(degenerate.0, "degenerate_agreement_key");
    let raw = mailbox_address_from_shared_secret(&zero, &pair).unwrap_err();
    assert_eq!(raw.0, "degenerate_agreement_key");
    let empty = mailbox_address_from_shared_secret(&[], &pair).unwrap_err();
    assert_eq!(empty.0, "degenerate_agreement_key");
}
