use dayward::{
    connect::*,
    crypto::*,
    pq,
    transport::{build_link, parse_untrusted_link, LinkKind, LinkPolicy, MAX_CONNECT_LINK_BYTES},
    wire, Error, Result,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
const SID: &str = "6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60";
const NOW: i64 = 1793534400;
// Test-only adapter; intentionally NOT offered as a durable production implementation.
#[derive(Default)]
struct Store {
    rows: BTreeMap<String, Session>,
    reject_write: bool,
}
impl SessionStore for Store {
    fn load(&self, s: &str) -> Result<Option<Session>> {
        Ok(self.rows.get(s).cloned())
    }
    fn insert(&mut self, row: &Session) -> Result<()> {
        if self.reject_write {
            return Err(Error("storage_failed".into()));
        }
        if self.rows.contains_key(row.session_id()) {
            return Err(Error("session_exists".into()));
        }
        self.rows.insert(row.session_id().into(), row.clone());
        Ok(())
    }
    fn replace(&mut self, old: &Session, new: &Session) -> Result<()> {
        if self.reject_write {
            return Err(Error("storage_failed".into()));
        }
        if self.rows.get(old.session_id()) != Some(old) {
            return Err(Error("state_conflict".into()));
        }
        self.rows.insert(new.session_id().into(), new.clone());
        Ok(())
    }
}
fn policy() -> LinkPolicy {
    LinkPolicy::new(&["example.com"]).unwrap()
}
fn verified_request(link: &str) -> VerifiedRequest {
    VerifiedRequest::from_link(link, LinkKind::ConnectRequest, &policy(), NOW).unwrap()
}
struct Pending {
    a: PairIdentity,
    b: PairIdentity,
    sa: Store,
    sb: Store,
    relay: MemoryCarrierRelay,
    accept: String,
}
fn pending() -> Pending {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    let mut sb = Store::default();
    let mut relay = MemoryCarrierRelay::new();
    let req = begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let verified = verified_request(&req);
    assert_eq!(verified.display_name(), Some("Alice"));
    let accept = accept_request(
        &mut sb,
        &mut relay,
        &b,
        verified,
        "Bob",
        NOW,
        &policy(),
        HumanApproval::after_affirmative_action(),
    )
    .unwrap();
    Pending {
        a,
        b,
        sa,
        sb,
        relay,
        accept,
    }
}
fn carrier_mailbox_of(link: &str, kind: LinkKind) -> String {
    let leg = VerifiedLeg::from_link(link, kind, &policy(), NOW).unwrap();
    let cap = base64_std(leg.value()["pq_carrier_capability"].as_str().unwrap());
    pq::carrier_mailbox(&cap).unwrap()
}
fn base64_std(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}
#[test]
fn complete_handshake_over_carriers_then_pair_secret_traffic_and_replay() {
    let Pending {
        a,
        b,
        mut sa,
        mut sb,
        mut relay,
        accept,
    } = pending();
    assert!(sa.rows[SID].active_pair_id().is_err());
    assert!(sb.rows[SID].active_pair_id().is_err());
    let ack = receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).unwrap();
    assert_eq!(sa.rows[SID].phase(), Phase::Active);
    assert_eq!(sa.rows[SID].outbound_link(), ack);
    assert!(sb.rows[SID].active_pair_id().is_err());
    let a_active = sa.rows[SID].clone();
    assert!(receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).is_err());
    assert!(sa.rows[SID] == a_active);
    receive_ack(&mut sb, &mut relay, &b, &ack, NOW, &policy()).unwrap();
    let b_active = sb.rows[SID].clone();
    assert!(receive_ack(&mut sb, &mut relay, &b, &ack, NOW, &policy()).is_err());
    assert!(sb.rows[SID] == b_active);
    let (ra, rb) = (&sa.rows[SID], &sb.rows[SID]);
    assert_eq!(ra.active_pair_id().unwrap(), rb.active_pair_id().unwrap());
    // Both sides hold the same hybrid secret and mailbox, and each pinned the other's key.
    assert_eq!(ra.pair_secret().unwrap(), rb.pair_secret().unwrap());
    assert_eq!(ra.mailbox_address().unwrap(), rb.mailbox_address().unwrap());
    assert_eq!(
        ra.peer_pq_signing_key().unwrap(),
        b.pq_signing_public().as_slice()
    );
    assert_eq!(
        rb.peer_pq_signing_key().unwrap(),
        a.pq_signing_public().as_slice()
    );
    let pair = ra.active_pair_id().unwrap();
    let secret_a = ra.pair_secret().unwrap();
    let secret_b = rb.pair_secret().unwrap();
    let message = seal_signed(
        &a,
        ra.peer_did().unwrap(),
        KeySource::PairSecret(&secret_a),
        pair,
        b"hello Bob",
    )
    .unwrap();
    assert_eq!(
        open_signed(
            &message,
            &did_decode(rb.peer_did().unwrap()).unwrap(),
            rb.peer_pq_signing_key().unwrap(),
            KeySource::PairSecret(&secret_b),
            rb.active_pair_id().unwrap(),
            &b.did().unwrap()
        )
        .unwrap(),
        b"hello Bob"
    );
    let reply = seal_signed(
        &b,
        &a.did().unwrap(),
        KeySource::PairSecret(&secret_b),
        pair,
        b"hello Alice",
    )
    .unwrap();
    assert_eq!(
        open_signed(
            &reply,
            &b.signing_public(),
            ra.peer_pq_signing_key().unwrap(),
            KeySource::PairSecret(&secret_a),
            pair,
            &a.did().unwrap()
        )
        .unwrap(),
        b"hello Alice"
    );
}
#[test]
fn links_stay_small_and_hold_no_post_quantum_material() {
    for name in ["A", &"x".repeat(256)] {
        let a = PairIdentity::generate().unwrap();
        let b = PairIdentity::generate().unwrap();
        let (mut sa, mut sb, mut relay) = (
            Store::default(),
            Store::default(),
            MemoryCarrierRelay::new(),
        );
        let req = begin(&mut sa, &a, SID, name, NOW, &policy()).unwrap();
        let accept = accept_request(
            &mut sb,
            &mut relay,
            &b,
            verified_request(&req),
            name,
            NOW,
            &policy(),
            HumanApproval::after_affirmative_action(),
        )
        .unwrap();
        let ack = receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).unwrap();
        receive_ack(&mut sb, &mut relay, &b, &ack, NOW, &policy()).unwrap();
        for link in [&req, &accept, &ack] {
            assert!(link.len() <= MAX_CONNECT_LINK_BYTES, "{} bytes", link.len());
            assert!(link.contains("#j="));
        }
        // Carriers hold the PQ material, links only commitments and hashes.
        let mailbox = carrier_mailbox_of(&accept, LinkKind::ConnectAccept);
        let carrier = &relay.fetch(&mailbox).unwrap()[0];
        assert!(carrier.len() > 3000 && carrier.len() <= pq::MAX_CARRIER_BYTES);
    }
    // A link over the cap is refused when it is built, never shared.
    let a = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    match begin(&mut sa, &a, SID, &"\u{20ac}".repeat(256), NOW, &policy()) {
        Ok(link) => assert!(link.len() <= MAX_CONNECT_LINK_BYTES),
        Err(e) => assert_eq!(e.0, "link_too_long"),
    }
}
fn mutate_signed(
    link: &str,
    kind: LinkKind,
    purpose: Purpose,
    signer: &PairIdentity,
    field: &str,
    value: Value,
) -> String {
    let parsed = parse_untrusted_link(link, kind, &policy()).unwrap();
    let jws = parsed.jws().unwrap();
    let mut body =
        wire::parse_json(&jws_verify(purpose, jws, &signer.signing_public(), None).unwrap())
            .unwrap();
    body[field] = value;
    let forged = jws_sign(purpose, &wire::canonical_json(&body).unwrap(), signer).unwrap();
    build_link(kind, SID, &Value::String(forged), &policy()).unwrap()
}
#[test]
fn tampered_accept_and_missing_or_wrong_carrier_leave_pending_row_untouched() {
    let Pending {
        a,
        b,
        mut sa,
        mut relay,
        accept,
        ..
    } = pending();
    let before = sa.rows[SID].clone();
    let refused = |sa: &mut Store, relay: &mut MemoryCarrierRelay, link: &str| {
        receive_accept(sa, relay, &a, link, NOW, &policy())
            .unwrap_err()
            .0
    };
    let forged = mutate_signed(
        &accept,
        LinkKind::ConnectAccept,
        Purpose::ConnectAccept,
        &b,
        "key_confirmation",
        json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    );
    assert_eq!(refused(&mut sa, &mut relay, &forged), "tag_mismatch");
    assert!(sa.rows[SID] == before);
    let forged = mutate_signed(
        &accept,
        LinkKind::ConnectAccept,
        Purpose::ConnectAccept,
        &b,
        "request_hash",
        json!("f".repeat(64)),
    );
    assert_eq!(
        refused(&mut sa, &mut relay, &forged),
        "request_hash_mismatch"
    );
    assert!(sa.rows[SID] == before);
    // The link names a carrier hash: a link pointing at another hash finds no carrier.
    let forged = mutate_signed(
        &accept,
        LinkKind::ConnectAccept,
        Purpose::ConnectAccept,
        &b,
        "pq_carrier_hash",
        json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    );
    assert_eq!(
        refused(&mut sa, &mut relay, &forged),
        "carrier_hash_mismatch"
    );
    assert!(sa.rows[SID] == before);
    // Carrier gone from the relay; then junk appended by someone holding the link.
    let mailbox = carrier_mailbox_of(&accept, LinkKind::ConnectAccept);
    let genuine = relay.fetch(&mailbox).unwrap();
    relay.clear(&mailbox);
    assert_eq!(refused(&mut sa, &mut relay, &accept), "carrier_missing");
    relay.append(&mailbox, "junk", "not a carrier");
    assert_eq!(
        refused(&mut sa, &mut relay, &accept),
        "carrier_hash_mismatch"
    );
    assert!(sa.rows[SID] == before);
    // The genuine carrier after the junk is still found and the handshake proceeds.
    relay.append(
        &mailbox,
        &pq::carrier_message_id(genuine[0].as_bytes()),
        &genuine[0],
    );
    receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).unwrap();
}
#[test]
fn self_connect_is_refused() {
    let a = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    let mut relay = MemoryCarrierRelay::new();
    let req = begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let mut sa2 = Store::default();
    assert_eq!(
        accept_request(
            &mut sa2,
            &mut relay,
            &a,
            verified_request(&req),
            "Alice",
            NOW,
            &policy(),
            HumanApproval::after_affirmative_action(),
        )
        .unwrap_err()
        .0,
        "peer_mismatch"
    );
    assert!(sa2.rows.is_empty());
}
#[test]
fn ack_tamper_wrong_signer_and_uncommitted_pq_key_leave_responder_untouched() {
    let Pending {
        a,
        b,
        mut sa,
        mut sb,
        mut relay,
        accept,
    } = pending();
    let ack = receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).unwrap();
    let before = sb.rows[SID].clone();
    for (field, value, reason) in [
        ("accept_hash", json!("f".repeat(64)), "accept_hash_mismatch"),
        (
            "key_confirmation",
            json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            "tag_mismatch",
        ),
    ] {
        let forged = mutate_signed(
            &ack,
            LinkKind::ConnectAck,
            Purpose::ConnectAck,
            &a,
            field,
            value,
        );
        assert_eq!(
            receive_ack(&mut sb, &mut relay, &b, &forged, NOW, &policy())
                .unwrap_err()
                .0,
            reason
        );
        assert!(sb.rows[SID] == before);
    }
    let mallory = PairIdentity::generate().unwrap();
    let parsed = parse_untrusted_link(&ack, LinkKind::ConnectAck, &policy()).unwrap();
    let mut payload = wire::parse_json(
        &jws_verify(
            Purpose::ConnectAck,
            parsed.jws().unwrap(),
            &a.signing_public(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    payload["signing_did"] = json!(mallory.did().unwrap());
    let jws = jws_sign(
        Purpose::ConnectAck,
        &wire::canonical_json(&payload).unwrap(),
        &mallory,
    )
    .unwrap();
    let forged = build_link(LinkKind::ConnectAck, SID, &Value::String(jws), &policy()).unwrap();
    assert_eq!(
        receive_ack(&mut sb, &mut relay, &b, &forged, NOW, &policy())
            .unwrap_err()
            .0,
        "peer_mismatch"
    );
    assert!(sb.rows[SID] == before);
}
#[test]
fn leg3_carrier_with_an_uncommitted_ml_dsa_key_is_refused() {
    // Same Ed25519 and X25519 keys, a different ML-DSA-65 key than leg 1 committed to.
    let a = PairIdentity::from_secrets([1; 32], [2; 32], [3; 32], [4; 32]);
    let a_swapped = PairIdentity::from_secrets([1; 32], [2; 32], [33; 32], [4; 32]);
    let b = PairIdentity::from_secrets([5; 32], [6; 32], [7; 32], [8; 32]);
    let request = make_request(&a, "Alice", NOW, SID, &policy()).unwrap();
    let verified = verified_request(&request.link);
    let accept = make_accept(&verified, &b, "Bob", NOW, &policy()).unwrap();
    let accept_leg =
        VerifiedLeg::from_link(&accept.link, LinkKind::ConnectAccept, &policy(), NOW).unwrap();
    let ack = make_ack(
        &request.jws,
        &accept_leg,
        std::slice::from_ref(&accept.carrier.body),
        &a_swapped,
        &policy(),
    )
    .unwrap();
    let ack_leg = VerifiedLeg::from_link(&ack.link, LinkKind::ConnectAck, &policy(), NOW).unwrap();
    let refused = complete_as_responder(
        &request.jws,
        &accept.jws,
        &ack_leg,
        std::slice::from_ref(&ack.carrier.body),
        &b,
    );
    assert_eq!(
        refused.err().unwrap().0,
        "pq_signing_key_commitment_mismatch"
    );
    // The honest initiator completes, and both derive the same PairSecret.
    let ack = make_ack(
        &request.jws,
        &accept_leg,
        std::slice::from_ref(&accept.carrier.body),
        &a,
        &policy(),
    )
    .unwrap();
    let ack_leg = VerifiedLeg::from_link(&ack.link, LinkKind::ConnectAck, &policy(), NOW).unwrap();
    let pair = complete_as_responder(
        &request.jws,
        &accept.jws,
        &ack_leg,
        std::slice::from_ref(&ack.carrier.body),
        &b,
    )
    .unwrap();
    assert_eq!(pair.pair_secret, ack.pair.pair_secret);
    assert_eq!(pair.peer_pq_signing_key, a.pq_signing_public());
    assert_eq!(ack.pair.peer_pq_signing_key, b.pq_signing_public());
    // Another (validly signed) leg-3 carrier is not the one this link's hash names.
    let other_ack = make_ack(
        &request.jws,
        &accept_leg,
        std::slice::from_ref(&accept.carrier.body),
        &a,
        &policy(),
    )
    .unwrap();
    let mixed = complete_as_responder(
        &request.jws,
        &accept.jws,
        &ack_leg,
        std::slice::from_ref(&other_ack.carrier.body),
        &b,
    );
    assert_eq!(mixed.err().unwrap().0, "carrier_hash_mismatch");
}
#[test]
fn durable_outbox_failure_prevents_activation_and_can_retry() {
    let Pending {
        a,
        b,
        mut sa,
        mut sb,
        mut relay,
        accept,
    } = pending();
    let before = sa.rows[SID].clone();
    sa.reject_write = true;
    assert_eq!(
        receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy())
            .unwrap_err()
            .0,
        "storage_failed"
    );
    assert!(sa.rows[SID] == before);
    assert!(sa.rows[SID].active_pair_id().is_err());
    sa.reject_write = false;
    let ack = receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).unwrap();
    assert_eq!(sa.rows[SID].outbound_link(), ack);
    let before = sb.rows[SID].clone();
    sb.reject_write = true;
    assert_eq!(
        receive_ack(&mut sb, &mut relay, &b, &ack, NOW, &policy())
            .unwrap_err()
            .0,
        "storage_failed"
    );
    assert!(sb.rows[SID] == before);
    sb.reject_write = false;
    receive_ack(&mut sb, &mut relay, &b, &ack, NOW, &policy()).unwrap();
}
#[test]
fn wrong_stored_request_binding_rejected_before_confirmation() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    let mut other = Store::default();
    let mut sb = Store::default();
    let mut relay = MemoryCarrierRelay::new();
    begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let unrelated = begin(&mut other, &a, SID, "Alice changed request", NOW, &policy()).unwrap();
    let accept = accept_request(
        &mut sb,
        &mut relay,
        &b,
        verified_request(&unrelated),
        "Bob",
        NOW,
        &policy(),
        HumanApproval::after_affirmative_action(),
    )
    .unwrap();
    let before = sa.rows[SID].clone();
    assert_eq!(
        receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy())
            .unwrap_err()
            .0,
        "request_hash_mismatch"
    );
    assert!(sa.rows[SID] == before);
}
#[test]
fn expired_prompt_no_persistence_and_duplicate_insert_no_overwrite() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    let mut sb = Store::default();
    let mut relay = MemoryCarrierRelay::new();
    let request = begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let before = sa.rows[SID].clone();
    assert!(begin(&mut sa, &a, SID, "Other", NOW, &policy()).is_err());
    assert!(sa.rows[SID] == before);
    assert!(accept_request(
        &mut sb,
        &mut relay,
        &b,
        verified_request(&request),
        "Bob",
        NOW + 72 * 3600 + 1,
        &policy(),
        HumanApproval::after_affirmative_action()
    )
    .is_err());
    assert!(sb.rows.is_empty());
}

#[test]
fn restore_every_phase_and_reject_corruption() {
    let Pending {
        a,
        b,
        mut sa,
        mut sb,
        mut relay,
        accept,
    } = pending();
    for row in [&sa.rows[SID], &sb.rows[SID]] {
        let bytes = row.to_persisted_bytes().unwrap();
        assert!(Session::from_persisted_bytes(&bytes, &policy()).unwrap() == *row);
    }
    let ack = receive_accept(&mut sa, &mut relay, &a, &accept, NOW, &policy()).unwrap();
    receive_ack(&mut sb, &mut relay, &b, &ack, NOW, &policy()).unwrap();
    for row in [&sa.rows[SID], &sb.rows[SID]] {
        let bytes = row.to_persisted_bytes().unwrap();
        assert!(Session::from_persisted_bytes(&bytes, &policy()).unwrap() == *row);
        for (field, value) in [
            ("session_id", json!("6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a61")),
            ("own_did", json!("not-a-did")),
            ("own_agreement", json!([1, 2, 3])),
            ("peer_did", json!(row.own_did())),
            ("peer_agreement", json!([1, 2, 3])),
            ("peer_pq_signing_key", json!([1, 2, 3])),
            ("pair_secret", json!(vec![0u8; 32])),
            ("pair_secret", Value::Null),
            ("pair_id", json!("f".repeat(64))),
            ("binding_hash", json!("invalid")),
            ("binding_hash", json!("f".repeat(64))),
            (
                "outbound_link",
                json!("https://attacker.invalid/connect/x#j=bogus"),
            ),
            ("phase", json!("Pending")),
        ] {
            let mut snapshot: Value = serde_json::from_slice(&bytes).unwrap();
            snapshot["session"][field] = value;
            assert!(
                Session::from_persisted_bytes(&serde_json::to_vec(&snapshot).unwrap(), &policy())
                    .is_err(),
                "corruption: {field}"
            );
        }
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["storage_version"] = json!(1);
        assert!(
            Session::from_persisted_bytes(&serde_json::to_vec(&value).unwrap(), &policy()).is_err()
        );
        let text = String::from_utf8(bytes).unwrap();
        let duplicate = text.replacen('{', "{\"storage_version\":2,", 1);
        assert!(Session::from_persisted_bytes(duplicate.as_bytes(), &policy()).is_err());
    }
}

/// Sign an arbitrary leg body as `id` and wrap it in its `#j=` link (test-only forgery).
fn forge_leg(kind: LinkKind, purpose: Purpose, id: &PairIdentity, v: Value) -> VerifiedLeg {
    let jws = jws_sign(purpose, &wire::canonical_json(&v).unwrap(), id).unwrap();
    let link = build_link(kind, SID, &Value::String(jws), &policy()).unwrap();
    VerifiedLeg::from_link(&link, kind, &policy(), NOW).unwrap()
}
fn std_b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
#[test]
fn self_connect_accept_and_self_ack_are_peer_mismatch() {
    // PROTOCOL.md §8.6 leg 2 step 7: an accept signed by the initiator's own DID.
    let a = PairIdentity::from_secrets([1; 32], [2; 32], [3; 32], [4; 32]);
    let request = make_request(&a, "Alice", NOW, SID, &policy()).unwrap();
    let accept = forge_leg(
        LinkKind::ConnectAccept,
        Purpose::ConnectAccept,
        &a,
        json!({
            "display_name": "Alice",
            "signing_did": a.did().unwrap(),
            "agreement_public_key": std_b64(&a.agreement_public()),
            "sent_at": wire::format_timestamp(NOW).unwrap(),
            "session_id": SID,
            "request_hash": sha256_hex(request.jws.as_bytes()),
            "key_confirmation": std_b64(&[0; 32]),
            "pq_carrier_capability": std_b64(&[7; 16]),
            "pq_carrier_hash": std_b64(&[8; 32]),
        }),
    );
    assert_eq!(
        make_ack(&request.jws, &accept, &[], &a, &policy())
            .err()
            .unwrap()
            .0,
        "peer_mismatch"
    );
    // Leg 3 step 7: a responder whose leg 1 came from its own DID refuses the ack.
    let ack = forge_leg(
        LinkKind::ConnectAck,
        Purpose::ConnectAck,
        &a,
        json!({
            "session_id": SID,
            "signing_did": a.did().unwrap(),
            "accept_hash": sha256_hex(accept.jws().as_bytes()),
            "key_confirmation": std_b64(&[0; 32]),
            "pq_carrier_capability": std_b64(&[9; 16]),
            "pq_carrier_hash": std_b64(&[10; 32]),
        }),
    );
    assert_eq!(
        complete_as_responder(&request.jws, accept.jws(), &ack, &[], &a)
            .err()
            .unwrap()
            .0,
        "peer_mismatch"
    );
}
#[test]
fn builder_refuses_a_link_over_the_cap_and_truncates_long_names() {
    let a = PairIdentity::from_secrets([1; 32], [2; 32], [3; 32], [4; 32]);
    let b = PairIdentity::from_secrets([5; 32], [6; 32], [7; 32], [8; 32]);
    // 256 backslashes: 256 UTF-8 bytes, but two bytes each in canonical JSON, so the accept
    // link passes 1536 bytes. The sender refuses to build it (TRANSPORT.md §14.4).
    let name = "\\".repeat(256);
    let request = make_request(&a, &name, NOW, SID, &policy()).unwrap();
    assert!(request.link.len() <= MAX_CONNECT_LINK_BYTES);
    let verified = verified_request(&request.link);
    assert_eq!(verified.display_name(), Some(name.as_str()));
    assert_eq!(
        make_accept(&verified, &b, &name, NOW, &policy())
            .err()
            .unwrap()
            .0,
        "link_too_long"
    );
    // A typed name over 256 UTF-8 bytes is cut at an extended grapheme cluster boundary
    // (PROTOCOL.md §8.2): an 18-byte ZWJ family that does not fit is dropped whole.
    let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
    let long = format!("{}{family}", "a".repeat(250));
    let request = make_request(&a, &long, NOW, SID, &policy()).unwrap();
    assert_eq!(
        verified_request(&request.link).display_name(),
        Some("a".repeat(250).as_str())
    );
    let accept = make_accept(&verified_request(&request.link), &b, &long, NOW, &policy()).unwrap();
    let leg =
        VerifiedLeg::from_link(&accept.link, LinkKind::ConnectAccept, &policy(), NOW).unwrap();
    assert_eq!(leg.display_name(), Some("a".repeat(250).as_str()));
}
