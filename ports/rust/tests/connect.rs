use dayward::{
    connect::*,
    crypto::*,
    transport::{build_link, parse_untrusted_link, LinkKind, LinkPolicy},
    wire, Error, Result,
};
use serde_json::json;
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
fn pending() -> (PairIdentity, PairIdentity, Store, Store, String) {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    let mut sb = Store::default();
    let req = begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let verified = VerifiedRequest::from_link(&req, &policy(), NOW).unwrap();
    assert_eq!(verified.display_name(), "Alice");
    let accept = accept_request(
        &mut sb,
        &b,
        verified,
        "Bob",
        NOW,
        &policy(),
        HumanApproval::after_affirmative_action(),
    )
    .unwrap();
    (a, b, sa, sb, accept)
}
#[test]
fn complete_handshake_encrypted_exchange_and_replay() {
    let (a, b, mut sa, mut sb, accept) = pending();
    assert!(sa.rows[SID].active_pair_id().is_err());
    assert!(sb.rows[SID].active_pair_id().is_err());
    let ack = receive_accept(&mut sa, &a, &accept, NOW, &policy()).unwrap();
    assert_eq!(sa.rows[SID].phase(), Phase::Active);
    assert_eq!(sa.rows[SID].outbound_link(), ack);
    assert!(sb.rows[SID].active_pair_id().is_err());
    let a_active = sa.rows[SID].clone();
    assert!(receive_accept(&mut sa, &a, &accept, NOW, &policy()).is_err());
    assert!(sa.rows[SID] == a_active);
    receive_ack(&mut sb, &b, &ack, NOW, &policy()).unwrap();
    let b_active = sb.rows[SID].clone();
    assert!(receive_ack(&mut sb, &b, &ack, NOW, &policy()).is_err());
    assert!(sb.rows[SID] == b_active);
    assert_eq!(
        sa.rows[SID].active_pair_id().unwrap(),
        sb.rows[SID].active_pair_id().unwrap()
    );
    let pair = sa.rows[SID].active_pair_id().unwrap();
    let message = seal_signed(
        &a,
        sa.rows[SID].peer_did().unwrap(),
        sa.rows[SID].peer_agreement_key().unwrap(),
        pair,
        b"hello Bob",
    )
    .unwrap();
    assert_eq!(
        open_signed(
            &message,
            &did_decode(sb.rows[SID].peer_did().unwrap()).unwrap(),
            b.agreement_secret(),
            sb.rows[SID].peer_agreement_key().unwrap(),
            sb.rows[SID].active_pair_id().unwrap(),
            &b.did().unwrap()
        )
        .unwrap(),
        b"hello Bob"
    );
    let reply = seal_signed(
        &b,
        &a.did().unwrap(),
        &a.agreement_public(),
        pair,
        b"hello Alice",
    )
    .unwrap();
    assert_eq!(
        open_signed(
            &reply,
            &b.signing_public(),
            a.agreement_secret(),
            &b.agreement_public(),
            pair,
            &a.did().unwrap()
        )
        .unwrap(),
        b"hello Alice"
    );
}
fn mutate_signed(
    link: &str,
    kind: LinkKind,
    purpose: Purpose,
    signer: &PairIdentity,
    field: &str,
    value: serde_json::Value,
) -> String {
    let parsed = parse_untrusted_link(link, kind, &policy()).unwrap();
    let jws = parsed.payload["jws"].as_str().unwrap();
    let mut body =
        wire::parse_json(&jws_verify(purpose, jws, &signer.signing_public()).unwrap()).unwrap();
    body[field] = value;
    let forged = jws_sign(
        purpose,
        &wire::canonical_json(&body).unwrap(),
        signer.signing_secret(),
    )
    .unwrap();
    build_link(kind, SID, &json!({"jws":forged}), &policy()).unwrap()
}
#[test]
fn tampered_confirmation_and_binding_leave_pending_row_untouched() {
    let (a, b, mut sa, _sb, accept) = pending();
    let before = sa.rows[SID].clone();
    let forged = mutate_signed(
        &accept,
        LinkKind::ConnectAccept,
        Purpose::ConnectAccept,
        &b,
        "key_confirmation",
        json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    );
    assert!(receive_accept(&mut sa, &a, &forged, NOW, &policy()).is_err());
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
        receive_accept(&mut sa, &a, &forged, NOW, &policy())
            .unwrap_err()
            .0,
        "request_hash_mismatch"
    );
    assert!(sa.rows[SID] == before);
}
#[test]
fn ack_tamper_and_wrong_signer_leave_responder_untouched() {
    let (a, b, mut sa, mut sb, accept) = pending();
    let ack = receive_accept(&mut sa, &a, &accept, NOW, &policy()).unwrap();
    let before = sb.rows[SID].clone();
    for (field, value) in [
        ("accept_hash", json!("f".repeat(64))),
        (
            "key_confirmation",
            json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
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
        assert!(receive_ack(&mut sb, &b, &forged, NOW, &policy()).is_err());
        assert!(sb.rows[SID] == before);
    }
    let mallory = PairIdentity::generate().unwrap();
    let parsed = parse_untrusted_link(&ack, LinkKind::ConnectAck, &policy()).unwrap();
    let mut payload = wire::parse_json(
        &jws_verify(
            Purpose::ConnectAck,
            parsed.payload["jws"].as_str().unwrap(),
            &a.signing_public(),
        )
        .unwrap(),
    )
    .unwrap();
    payload["signing_did"] = json!(mallory.did().unwrap());
    let jws = jws_sign(
        Purpose::ConnectAck,
        &wire::canonical_json(&payload).unwrap(),
        mallory.signing_secret(),
    )
    .unwrap();
    let forged = build_link(LinkKind::ConnectAck, SID, &json!({"jws":jws}), &policy()).unwrap();
    assert_eq!(
        receive_ack(&mut sb, &b, &forged, NOW, &policy())
            .unwrap_err()
            .0,
        "peer_signer_mismatch"
    );
    assert!(sb.rows[SID] == before);
}
#[test]
fn durable_outbox_failure_prevents_activation_and_can_retry() {
    let (a, b, mut sa, mut sb, accept) = pending();
    let before = sa.rows[SID].clone();
    sa.reject_write = true;
    assert_eq!(
        receive_accept(&mut sa, &a, &accept, NOW, &policy())
            .unwrap_err()
            .0,
        "storage_failed"
    );
    assert!(sa.rows[SID] == before);
    assert!(sa.rows[SID].active_pair_id().is_err());
    sa.reject_write = false;
    let ack = receive_accept(&mut sa, &a, &accept, NOW, &policy()).unwrap();
    assert_eq!(sa.rows[SID].outbound_link(), ack);
    let before = sb.rows[SID].clone();
    sb.reject_write = true;
    assert_eq!(
        receive_ack(&mut sb, &b, &ack, NOW, &policy())
            .unwrap_err()
            .0,
        "storage_failed"
    );
    assert!(sb.rows[SID] == before);
    sb.reject_write = false;
    receive_ack(&mut sb, &b, &ack, NOW, &policy()).unwrap();
}
#[test]
fn wrong_stored_request_binding_rejected_before_confirmation() {
    let a = PairIdentity::generate().unwrap();
    let b = PairIdentity::generate().unwrap();
    let mut sa = Store::default();
    let mut other = Store::default();
    let mut sb = Store::default();
    begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let unrelated = begin(&mut other, &a, SID, "Alice changed request", NOW, &policy()).unwrap();
    let accept = accept_request(
        &mut sb,
        &b,
        VerifiedRequest::from_link(&unrelated, &policy(), NOW).unwrap(),
        "Bob",
        NOW,
        &policy(),
        HumanApproval::after_affirmative_action(),
    )
    .unwrap();
    let before = sa.rows[SID].clone();
    assert_eq!(
        receive_accept(&mut sa, &a, &accept, NOW, &policy())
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
    let request = begin(&mut sa, &a, SID, "Alice", NOW, &policy()).unwrap();
    let before = sa.rows[SID].clone();
    assert!(begin(&mut sa, &a, SID, "Other", NOW, &policy()).is_err());
    assert!(sa.rows[SID] == before);
    let verified = VerifiedRequest::from_link(&request, &policy(), NOW).unwrap();
    assert!(accept_request(
        &mut sb,
        &b,
        verified,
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
    let (a, b, mut sa, mut sb, accept) = pending();
    for row in [&sa.rows[SID], &sb.rows[SID]] {
        let bytes = row.to_persisted_bytes().unwrap();
        assert!(Session::from_persisted_bytes(&bytes, &policy()).unwrap() == *row);
    }
    let ack = receive_accept(&mut sa, &a, &accept, NOW, &policy()).unwrap();
    receive_ack(&mut sb, &b, &ack, NOW, &policy()).unwrap();
    for row in [&sa.rows[SID], &sb.rows[SID]] {
        let bytes = row.to_persisted_bytes().unwrap();
        assert!(Session::from_persisted_bytes(&bytes, &policy()).unwrap() == *row);
        for (field, value) in [
            ("session_id", json!("6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a61")),
            ("own_did", json!("not-a-did")),
            ("own_agreement", json!([1, 2, 3])),
            ("peer_did", json!(row.own_did())),
            ("peer_agreement", json!([1, 2, 3])),
            ("pair_id", json!("f".repeat(64))),
            ("binding_hash", json!("invalid")),
            ("binding_hash", json!("f".repeat(64))),
            (
                "outbound_link",
                json!("https://attacker.invalid/connect/x#p=bogus"),
            ),
            ("phase", json!("Pending")),
        ] {
            let mut snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            snapshot["session"][field] = value;
            assert!(
                Session::from_persisted_bytes(&serde_json::to_vec(&snapshot).unwrap(), &policy())
                    .is_err(),
                "corruption: {field}"
            );
        }
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["storage_version"] = json!(2);
        assert!(
            Session::from_persisted_bytes(&serde_json::to_vec(&value).unwrap(), &policy()).is_err()
        );
        let text = String::from_utf8(bytes).unwrap();
        let duplicate = text.replacen('{', "{\"storage_version\":1,", 1);
        assert!(Session::from_persisted_bytes(duplicate.as_bytes(), &policy()).is_err());
    }
}
