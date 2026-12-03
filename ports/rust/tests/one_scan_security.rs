use base64::{engine::general_purpose::STANDARD, Engine};
use dayward::{
    crypto::PairIdentity,
    one_scan::{self, DurableStore, Invite, ReplyKind, Session, SessionRecord},
    Result,
};
use serde_json::json;
#[derive(Default)]
struct Store(Option<SessionRecord>);
impl DurableStore for Store {
    fn load(&mut self, _: &str) -> Result<Option<SessionRecord>> {
        Ok(self.0.clone())
    }
    fn compare_and_set(
        &mut self,
        _: &str,
        old: Option<&SessionRecord>,
        new: &SessionRecord,
    ) -> Result<bool> {
        if self.0.as_ref() != old {
            return Ok(false);
        }
        self.0 = Some(new.clone());
        Ok(true)
    }
}
fn invite(a: &PairIdentity) -> Invite {
    Invite::from_value(&json!({"capability":"42424242424242424242424242424242","expires_at":"2026-08-10T09:05:00Z","initiator_agreement_public_key":STANDARD.encode(a.agreement_public()),"initiator_did":a.did().unwrap(),"initiator_display_name":"Alice","initiator_pq_signing_key_commitment":STANDARD.encode(a.pq_signing_key_commitment()),"session_id":"one-scan-security"})).unwrap()
}
fn time() -> i64 {
    1786352400
}
fn setup() -> (Session, Session, Store, Store, Vec<u8>) {
    let a = PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]);
    let b = PairIdentity::from_secrets([3; 32], [4; 32], [103; 32], [104; 32]);
    let i = invite(&a);
    let (mut sa, mut sb) = (Store::default(), Store::default());
    let a = Session::shower(i.clone(), a, time(), 300, &mut sa).unwrap();
    let (b, w) = Session::scanner(i, b, "Bob", time(), 300, &mut sb).unwrap();
    (a, b, sa, sb, w)
}
#[test]
fn receipt_before_code_and_durable_human_gate() {
    let (a, b, mut sa, mut sb, w) = setup();
    assert!(b.display_code(&mut sb, time()).is_err());
    assert!(b.approve(&mut sb, time()).is_err());
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    assert!(b.display_code(&mut sb, time()).is_err());
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    assert_eq!(
        a.display_code(&mut sa, time()).unwrap(),
        b.display_code(&mut sb, time()).unwrap()
    );
    assert!(b.activate(&mut sb, || Ok(vec![]), time).is_err());
    // Persist to bytes, drop the in-process record, and reconstruct it, not a clone.
    let persisted = sb.0.as_ref().unwrap().to_persisted_bytes().unwrap();
    sb.0 = None;
    sb.0 = Some(SessionRecord::from_persisted_bytes(&persisted).unwrap());
    let restored = Session::resume(
        invite(&PairIdentity::from_secrets(
            [1; 32], [2; 32], [101; 32], [102; 32],
        )),
        PairIdentity::from_secrets([3; 32], [4; 32], [103; 32], [104; 32]),
        &mut sb,
    )
    .unwrap();
    assert!(restored.activate(&mut sb, || Ok(vec![]), time).is_err());
    a.approve(&mut sa, time()).unwrap();
    let mut confirm = String::new();
    a.emit_confirmation(&mut sa, time, |j| {
        confirm = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&confirm, ReplyKind::Confirm, &mut sb, time)
        .unwrap();
    assert!(b.activate(&mut sb, || Ok(vec![]), time).is_err());
    b.approve(&mut sb, time()).unwrap();
    let pa = a.activate(&mut sa, || Ok(vec![]), time).unwrap();
    let pb = b.activate(&mut sb, || Ok(vec![]), time).unwrap();
    assert_eq!(pa, pb);
    // Wire 0.2: both hold the same PairSecret (shower encapsulated, scanner decapsulated) and
    // each pinned the other's ML-DSA-65 key; traffic is sealed under the PairSecret.
    let (alice, bob) = (
        a.active_pair(&mut sa).unwrap(),
        b.active_pair(&mut sb).unwrap(),
    );
    assert_eq!(alice.pair_secret(), bob.pair_secret());
    assert_eq!(
        alice.mailbox_address().unwrap(),
        bob.mailbox_address().unwrap()
    );
    let (ida, idb) = identities();
    assert_eq!(
        alice.peer_pq_signing_key(),
        idb.pq_signing_public().as_slice()
    );
    assert_eq!(
        bob.peer_pq_signing_key(),
        ida.pq_signing_public().as_slice()
    );
    let sealed = dayward::crypto::seal_signed(
        &ida,
        alice.peer_did(),
        dayward::crypto::KeySource::PairSecret(alice.pair_secret()),
        alice.pair_id(),
        b"hello",
    )
    .unwrap();
    assert_eq!(
        dayward::crypto::open_signed(
            &sealed,
            &dayward::crypto::did_decode(bob.peer_did()).unwrap(),
            bob.peer_pq_signing_key(),
            dayward::crypto::KeySource::PairSecret(bob.pair_secret()),
            bob.pair_id(),
            bob.own_did(),
        )
        .unwrap(),
        b"hello"
    );
}
fn identities() -> (PairIdentity, PairIdentity) {
    (
        PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]),
        PairIdentity::from_secrets([3; 32], [4; 32], [103; 32], [104; 32]),
    )
}
/// Replace the wrapper's unsigned ML-DSA-65 key, as a relay could.
fn with_pq_key(wrapper: &[u8], key: &[u8]) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(wrapper).unwrap();
    v["sender_pq_signing_public_key"] = json!(STANDARD.encode(key));
    serde_json::to_vec(&v).unwrap()
}
#[test]
fn qr_commitment_authenticates_the_shower_and_its_key_is_pinned() {
    let (a, b, mut sa, mut sb, w) = setup();
    let mallory = PairIdentity::from_secrets([9; 32], [10; 32], [109; 32], [110; 32]);
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    // A shower message whose ML-DSA-65 key is not the one the QR committed to is refused
    // before anything is verified or pinned.
    let before = sb.0.clone();
    let swapped = with_pq_key(receipt.as_bytes(), &mallory.pq_signing_public());
    assert_eq!(
        b.receive_reply(&swapped, ReplyKind::LockReceipt, &mut sb, time)
            .unwrap_err()
            .0,
        "pq_signing_key_commitment_mismatch"
    );
    assert!(sb.0 == before);
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    a.approve(&mut sa, time()).unwrap();
    b.approve(&mut sb, time()).unwrap();
    let confirm = a.confirmation(&mut sa, time()).unwrap();
    // After the pin, a later message with any other key is refused as a pin mismatch.
    let before = sb.0.clone();
    let swapped = with_pq_key(confirm.as_bytes(), &mallory.pq_signing_public());
    assert_eq!(
        b.receive_reply(&swapped, ReplyKind::Confirm, &mut sb, time)
            .unwrap_err()
            .0,
        "pinned_pq_signing_key_mismatch"
    );
    assert!(sb.0 == before);
    b.receive_reply(&confirm, ReplyKind::Confirm, &mut sb, time)
        .unwrap();
    // The shower requires the wrapper key to be the deposit's signed responder key.
    let (a2, _, mut sa2, _, w2) = setup();
    let swapped = with_pq_key(&w2, &mallory.pq_signing_public());
    assert!(a2
        .lock_deposit(&swapped, &mut sa2, time, |_| Ok(()))
        .is_err());
    a2.lock_deposit(&w2, &mut sa2, time, |_| Ok(())).unwrap();
}
#[test]
fn dayward_0_6_qr_is_legacy_and_canonical_invite_without_commitment_is_malformed() {
    let (a, _) = identities();
    let old = json!({"capability":"42424242424242424242424242424242","expires_at":"2026-08-10T09:05:00Z","initiator_agreement_public_key":STANDARD.encode(a.agreement_public()),"initiator_did":a.did().unwrap(),"initiator_display_name":"Alice","session_id":"one-scan-security"});
    let bytes = serde_json::to_vec(&old).unwrap();
    let qr = format!("rdv1p:{}", dayward::crypto::b64url_encode(&bytes));
    assert_eq!(Invite::parse_qr(&qr).err().unwrap().0, "legacy_protocol");
    assert_eq!(Invite::parse(&bytes).err().unwrap().0, "malformed_payload");
    // A generated invite carries the commitment and round-trips through its QR.
    let fresh = Invite::generate(&a, "Alice", "s-1", time(), 300).unwrap();
    assert_eq!(
        fresh.pq_signing_key_commitment(),
        a.pq_signing_key_commitment().to_vec()
    );
    let qr = fresh.qr_text().unwrap();
    assert_eq!(
        Invite::parse_qr(&qr).unwrap().canonical_bytes().unwrap(),
        fresh.canonical_bytes().unwrap()
    );
    // The shower must hold the key its QR commits to.
    let (_, b) = identities();
    let mut wrong = old.clone();
    wrong["initiator_pq_signing_key_commitment"] =
        json!(STANDARD.encode(b.pq_signing_key_commitment()));
    let invite = Invite::from_value(&wrong).unwrap();
    let mut store = Store::default();
    assert_eq!(
        Session::shower(invite, a, time(), 300, &mut store)
            .err()
            .unwrap()
            .0,
        "local_identity_mismatch"
    );
}
#[test]
fn failed_receipt_emit_never_exposes_code_and_lock_never_moves() {
    let (a, _, mut sa, _, w) = setup();
    assert!(a
        .lock_deposit(&w, &mut sa, time, |_| Err(dayward::Error("offline".into())))
        .is_err());
    assert!(a.display_code(&mut sa, time()).is_err());
    assert!(a.lock_deposit(&w, &mut sa, time, |_| Ok(())).is_err());
    a.emit_lock_receipt(&mut sa, time, |_| Ok(())).unwrap();
    assert!(a.display_code(&mut sa, time()).is_ok());
}
#[test]
fn receipt_retry_after_crash_appends_the_identical_jws() {
    // A crash after the mailbox append but before the durable "receipt sent" commit
    // looks to the caller like a failed emit whose bytes nevertheless left the device.
    let (a, b, mut sa, mut sb, w) = setup();
    let mut appended: Vec<String> = Vec::new();
    assert!(a
        .lock_deposit(&w, &mut sa, time, |j| {
            appended.push(j.into());
            Err(dayward::Error("crashed_after_append".into()))
        })
        .is_err());
    assert!(a.display_code(&mut sa, time()).is_err());
    // The pending receipt was durable before the first append and survives a restart.
    let persisted = sa.0.as_ref().unwrap().to_persisted_bytes().unwrap();
    sa.0 = Some(SessionRecord::from_persisted_bytes(&persisted).unwrap());
    let restarted = Session::resume_from_store(
        "one-scan-security",
        PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]),
        &mut sa,
    )
    .unwrap();
    restarted
        .emit_lock_receipt(&mut sa, time, |j| {
            appended.push(j.into());
            Ok(())
        })
        .unwrap();
    // A later retry (for example an uncertain second append) still re-sends the same bytes.
    restarted
        .emit_lock_receipt(&mut sa, time, |j| {
            appended.push(j.into());
            Ok(())
        })
        .unwrap();
    assert_eq!(appended.len(), 3);
    assert!(appended.iter().all(|j| j == &appended[0]));
    assert!(restarted.display_code(&mut sa, time()).is_ok());
    b.receive_reply(&appended[0], ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    assert_eq!(
        restarted.display_code(&mut sa, time()).unwrap(),
        b.display_code(&mut sb, time()).unwrap()
    );
}
#[test]
fn authenticated_decline_vetoes_activation() {
    let (a, b, mut sa, mut sb, w) = setup();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    a.approve(&mut sa, time()).unwrap();
    let decline = b.decline(&mut sb, time()).unwrap();
    assert_eq!(
        a.activate(&mut sa, || Ok(vec![decline.clone()]), time)
            .unwrap_err()
            .0,
        "pairing_declined"
    );
}
#[test]
fn clock_rechecked_after_network_and_wrong_receipt_rejected() {
    let (a, b, mut sa, mut sb, w) = setup();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    let mut tampered = receipt.into_bytes();
    let end = tampered.len() - 5;
    tampered[end] = if tampered[end] == b'A' { b'B' } else { b'A' };
    assert!(b
        .receive_reply(
            std::str::from_utf8(&tampered).unwrap(),
            ReplyKind::LockReceipt,
            &mut sb,
            time
        )
        .is_err());
    assert!(b.display_code(&mut sb, time()).is_err());
    a.approve(&mut sa, time()).unwrap();
    assert_eq!(
        a.activate(&mut sa, || Ok(vec![]), || time() + 301)
            .unwrap_err()
            .0,
        "expired"
    );
}
#[test]
fn duplicate_keys_and_reply_discriminants_rejected() {
    assert!(Invite::parse(br#"{"session_id":"a","session_id":"b"}"#).is_err());
    let mut r = json!({"session_id":"a","deposit_hash":"a".repeat(64),"declined_deposit_hash":"a".repeat(64),"key_confirmation":STANDARD.encode([0;32])});
    // Wire 0.2: a confirm also requires its X-Wing ciphertext; a decline does not.
    assert_eq!(
        one_scan::Reply::from_value(ReplyKind::Confirm, &r)
            .unwrap_err()
            .0,
        "malformed_payload"
    );
    assert!(one_scan::Reply::from_value(ReplyKind::Decline, &r).is_ok());
    r["kem_ciphertext"] = json!(STANDARD.encode([1u8; 1120]));
    assert!(one_scan::Reply::from_value(ReplyKind::Confirm, &r).is_ok());
    r["kem_ciphertext"] = json!(STANDARD.encode([1u8; 1119]));
    assert_eq!(
        one_scan::Reply::from_value(ReplyKind::Confirm, &r)
            .unwrap_err()
            .0,
        "invalid_kem_ciphertext"
    );
    assert_eq!(one_scan::check_code_digits(&[255; 32]).unwrap(), "639935");
}

#[test]
fn receipt_for_another_scanner_cannot_unlock_digits() {
    let (a, b, mut sa, mut sb, w) = setup();
    let mut sc = Store::default();
    let (c, _) = Session::scanner(
        invite(&PairIdentity::from_secrets(
            [1; 32], [2; 32], [101; 32], [102; 32],
        )),
        PairIdentity::from_secrets([5; 32], [6; 32], [105; 32], [106; 32]),
        "Mallory",
        time(),
        300,
        &mut sc,
    )
    .unwrap();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    assert!(c
        .receive_reply(&receipt, ReplyKind::LockReceipt, &mut sc, time)
        .is_err());
    assert!(c.display_code(&mut sc, time()).is_err());
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    assert!(b.display_code(&mut sb, time()).is_ok());
}
#[test]
fn scanner_deadline_is_clamped_and_network_failure_never_activates() {
    let a = PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]);
    let far = Invite::generate(&a, "Alice", "future", time(), 86_400).unwrap();
    assert_eq!(far.effective_deadline(time(), 300).unwrap(), time() + 300);
    let (a, b, mut sa, mut sb, w) = setup();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    a.approve(&mut sa, time()).unwrap();
    assert!(a
        .activate(
            &mut sa,
            || Err(dayward::Error("network_unavailable".into())),
            time
        )
        .is_err());
    assert!(a.active_pair(&mut sa).is_err());
}
#[test]
fn wrapper_reserialization_does_not_change_locked_binding() {
    let (a, b, mut sa, mut sb, w) = setup();
    let value: serde_json::Value = serde_json::from_slice(&w).unwrap();
    let changed = serde_json::to_vec_pretty(&value).unwrap();
    let mut receipt = String::new();
    a.lock_deposit(&changed, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    assert_eq!(
        a.display_code(&mut sa, time()).unwrap(),
        b.display_code(&mut sb, time()).unwrap()
    );
}
#[test]
fn deadline_rechecked_after_receipt_append() {
    let (a, _, mut sa, _, w) = setup();
    use std::cell::Cell;
    let now = Cell::new(time());
    assert!(a
        .lock_deposit(
            &w,
            &mut sa,
            || now.get(),
            |_| {
                now.set(time() + 301);
                Ok(())
            }
        )
        .is_err());
    assert!(a.display_code(&mut sa, time()).is_err());
}

#[test]
fn qr_hash_binds_exact_scanned_bytes_and_limit_matches_reference() {
    let i = invite(&PairIdentity::from_secrets(
        [1; 32], [2; 32], [101; 32], [102; 32],
    ));
    let canonical = i.canonical_bytes().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
    let spaced = serde_json::to_vec_pretty(&value).unwrap();
    let qr = format!("rdv1p:{}", dayward::crypto::b64url_encode(&spaced));
    let parsed = Invite::parse_qr(&qr).unwrap();
    assert_eq!(parsed.canonical_bytes().unwrap(), canonical);
    assert_eq!(
        parsed.payload_hash().unwrap(),
        dayward::crypto::sha256_hex(&spaced)
    );
    assert_ne!(parsed.payload_hash().unwrap(), i.payload_hash().unwrap());
    assert_eq!(
        Invite::parse_qr(&format!("rdv1p:{}", "A".repeat(8193 - 6)))
            .err()
            .unwrap()
            .0,
        "payload_too_large"
    );
    assert!(one_scan::check_deadline(100, 100).is_ok());
    assert!(one_scan::check_deadline(100, 101).is_err());
}

#[test]
fn invalid_unrelated_declines_do_not_block_activation() {
    let (a, _, mut sa, _, w) = setup();
    a.lock_deposit(&w, &mut sa, time, |_| Ok(())).unwrap();
    a.approve(&mut sa, time()).unwrap();
    a.emit_confirmation(&mut sa, time, |_| Ok(())).unwrap();
    let attacker = PairIdentity::from_secrets([7; 32], [8; 32], [107; 32], [108; 32]);
    let owner = PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]);
    let i = invite(&owner);
    let fake=serde_json::to_vec(&json!({"session_id":i.session_id(),"declined_deposit_hash":"a".repeat(64),"key_confirmation":STANDARD.encode([0;32])})).unwrap();
    let unrelated = String::from_utf8(
        one_scan::FirstContact::seal(
            &attacker,
            &owner.did().unwrap(),
            &owner.agreement_public(),
            &i.mailbox_id().unwrap(),
            &fake,
        )
        .unwrap()
        .canonical_bytes()
        .unwrap(),
    )
    .unwrap();
    assert!(a
        .activate(
            &mut sa,
            || Ok(vec!["garbage".into(), unrelated.clone()]),
            time
        )
        .is_ok());
}

#[test]
fn confirm_outbox_blocks_activation_until_append_and_survives_restart() {
    let (a, b, mut sa, mut sb, w) = setup();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    a.approve(&mut sa, time()).unwrap();
    let queued = a.confirmation(&mut sa, time()).unwrap();
    assert_eq!(
        a.activate(&mut sa, || Ok(vec![]), time).unwrap_err().0,
        "confirmation_not_emitted"
    );
    assert!(a
        .emit_confirmation(&mut sa, time, |j| {
            assert_eq!(j, queued);
            Err(dayward::Error("offline".into()))
        })
        .is_err());
    assert!(a.active_pair(&mut sa).is_err());
    let persisted = sa.0.as_ref().unwrap().to_persisted_bytes().unwrap();
    sa.0 = None;
    sa.0 = Some(SessionRecord::from_persisted_bytes(&persisted).unwrap());
    let resumed = Session::resume_from_store(
        "one-scan-security",
        PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]),
        &mut sa,
    )
    .unwrap();
    assert_eq!(resumed.confirmation(&mut sa, time()).unwrap(), queued);
    resumed
        .emit_confirmation(&mut sa, time, |j| {
            assert_eq!(j, queued);
            Ok(())
        })
        .unwrap();
    b.receive_reply(&queued, ReplyKind::Confirm, &mut sb, time)
        .unwrap();
    b.approve(&mut sb, time()).unwrap();
    assert_eq!(
        resumed.activate(&mut sa, || Ok(vec![]), time).unwrap(),
        b.activate(&mut sb, || Ok(vec![]), time).unwrap()
    );
    // Already-active restart still permits idempotent re-emission of queued bytes.
    let resumed = Session::resume_from_store(
        "one-scan-security",
        PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]),
        &mut sa,
    )
    .unwrap();
    resumed
        .emit_confirmation(&mut sa, time, |j| {
            assert_eq!(j, queued);
            Ok(())
        })
        .unwrap();
}

#[test]
fn authenticated_decline_storage_failure_is_not_swallowed() {
    struct Broken(Store);
    impl DurableStore for Broken {
        fn load(&mut self, s: &str) -> Result<Option<SessionRecord>> {
            self.0.load(s)
        }
        fn compare_and_set(
            &mut self,
            _: &str,
            _: Option<&SessionRecord>,
            _: &SessionRecord,
        ) -> Result<bool> {
            Err(dayward::Error("disk_unavailable".into()))
        }
    }
    let (a, b, mut sa, mut sb, w) = setup();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    a.approve(&mut sa, time()).unwrap();
    a.emit_confirmation(&mut sa, time, |_| Ok(())).unwrap();
    let decline = b.decline(&mut sb, time()).unwrap();
    let mut broken = Broken(sa);
    assert_eq!(
        a.activate(&mut broken, || Ok(vec![decline.clone()]), time)
            .unwrap_err()
            .0,
        "disk_unavailable"
    );
    assert!(a.active_pair(&mut broken).is_err());
}

#[test]
fn persisted_signed_material_and_gate_corruption_fail_closed() {
    let (a, b, mut sa, mut sb, w) = setup();
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    a.approve(&mut sa, time()).unwrap();
    a.confirmation(&mut sa, time()).unwrap();
    let valid = sa.0.as_ref().unwrap().to_persisted_bytes().unwrap();
    for key in ["deposit_jws", "confirm_jws", "receipt_jws"] {
        let mut v: serde_json::Value = serde_json::from_slice(&valid).unwrap();
        v[key] = json!("garbage");
        let changed = serde_json::to_vec(&v).unwrap();
        let mut corrupted = Store(Some(SessionRecord::from_persisted_bytes(&changed).unwrap()));
        assert!(
            Session::resume_from_store(
                "one-scan-security",
                PairIdentity::from_secrets([1; 32], [2; 32], [101; 32], [102; 32]),
                &mut corrupted
            )
            .is_err(),
            "{key}"
        );
    }
    let (_, _, _, mut scanner, w) = setup();
    let _ = w;
    let mut v: serde_json::Value =
        serde_json::from_slice(&scanner.0.as_ref().unwrap().to_persisted_bytes().unwrap()).unwrap();
    v["receipt_ready"] = json!(true);
    v["human_approved"] = json!(true);
    scanner.0 =
        Some(SessionRecord::from_persisted_bytes(&serde_json::to_vec(&v).unwrap()).unwrap());
    assert!(Session::resume_from_store(
        "one-scan-security",
        PairIdentity::from_secrets([3; 32], [4; 32], [103; 32], [104; 32]),
        &mut scanner
    )
    .is_err());
    assert!(SessionRecord::from_persisted_bytes(br#"{"active":true,"active":false}"#).is_err());
    assert!(SessionRecord::from_persisted_bytes(&vec![b' '; 1_100_000]).is_err());
}

#[test]
fn outer_key_with_the_same_shared_secret_is_refused() {
    // The inverse of Bob's agreement key mod 2^255-19: different canonical bytes, same
    // X25519 secret. A relay can swap it in, because the outer key is not signed.
    const TWIN: &str = "TM3IkggQJJ315bad42YAmusdEgTDOFuI/7EYR053XmM=";
    let (a, _, mut sa, _, w) = setup();
    let i = invite(&PairIdentity::from_secrets(
        [1; 32], [2; 32], [101; 32], [102; 32],
    ));
    let mailbox = i.mailbox_id().unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&w).unwrap();
    assert_ne!(v["sender_agreement_public_key"], TWIN);
    v["sender_agreement_public_key"] = json!(TWIN);
    let swapped = serde_json::to_vec(&v).unwrap();
    // The AEAD alone accepts the substitute, so the inner key comparison is load-bearing.
    let contact = one_scan::FirstContact::parse(&swapped).unwrap();
    let opened = contact.open(&[2; 32], &mailbox, i.initiator_did());
    assert!(opened.is_ok());
    let refused = a.lock_deposit(&swapped, &mut sa, time, |_| Ok(()));
    assert_eq!(refused.unwrap_err().0, "sender_agreement_key_mismatch");
    a.lock_deposit(&w, &mut sa, time, |_| Ok(())).unwrap();
}

/// Seal `plaintext` as `sender` to `recipient` under the X25519 bootstrap key and wrap it
/// with the sender's own keys: a correctly signed message whose CONTENT a test chooses.
fn sealed_wrapper(sender: &PairIdentity, recipient: &PairIdentity, plaintext: &[u8]) -> Vec<u8> {
    let mailbox = invite(&identities().0).mailbox_id().unwrap();
    one_scan::FirstContact::seal(
        sender,
        &recipient.did().unwrap(),
        &recipient.agreement_public(),
        &mailbox,
        plaintext,
    )
    .unwrap()
    .canonical_bytes()
    .unwrap()
}

#[test]
fn shower_checks_a_deposit_in_order_with_named_reasons() {
    // TRANSPORT.md §13.10.3 step 4 and the opener order: agreement key, signer, ML-DSA-65
    // key, session, QR hash, then the tag. Each deposit below is genuinely signed by the
    // scanner, so only the named check can refuse it.
    let (a_id, b_id) = identities();
    let mallory = PairIdentity::from_secrets([9; 32], [10; 32], [109; 32], [110; 32]);
    let (_, _, _, _, w) = setup();
    let mailbox = invite(&a_id).mailbox_id().unwrap();
    let (plain, _) = one_scan::FirstContact::parse(&w)
        .unwrap()
        .open(a_id.agreement_secret(), &mailbox, &a_id.did().unwrap())
        .unwrap();
    let genuine: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    let cases = [
        (
            "responder_did",
            json!(mallory.did().unwrap()),
            "responder_did_mismatch",
        ),
        (
            "responder_pq_signing_public_key",
            json!(STANDARD.encode(mallory.pq_signing_public())),
            "pinned_pq_signing_key_mismatch",
        ),
        ("session_id", json!("another-session"), "session_mismatch"),
        (
            "qr_payload_hash",
            json!("f".repeat(64)),
            "qr_payload_hash_mismatch",
        ),
        (
            "key_confirmation",
            json!(STANDARD.encode([0u8; 32])),
            "tag_mismatch",
        ),
    ];
    for (field, value, reason) in cases {
        let (a, _, mut sa, _, _) = setup();
        let mut d = genuine.clone();
        d[field] = value;
        let bytes = one_scan::Deposit::from_value(&d)
            .unwrap()
            .canonical_bytes()
            .unwrap();
        let wrapper = sealed_wrapper(&b_id, &a_id, &bytes);
        let before = sa.0.clone();
        assert_eq!(
            a.lock_deposit(&wrapper, &mut sa, time, |_| Ok(()))
                .unwrap_err()
                .0,
            reason,
            "{field}"
        );
        assert!(sa.0 == before, "{field}");
    }
    // The signed deposit's agreement key differs from the wrapper's (the scanner signed
    // another key than the one it seals with): `sender_agreement_key_mismatch`.
    let (a, _, mut sa, _, _) = setup();
    let mut d = genuine.clone();
    d["responder_agreement_public_key"] = json!(STANDARD.encode(mallory.agreement_public()));
    let bytes = one_scan::Deposit::from_value(&d)
        .unwrap()
        .canonical_bytes()
        .unwrap();
    assert_eq!(
        a.lock_deposit(
            &sealed_wrapper(&b_id, &a_id, &bytes),
            &mut sa,
            time,
            |_| Ok(())
        )
        .unwrap_err()
        .0,
        "sender_agreement_key_mismatch"
    );
}

#[test]
fn scanner_cross_checks_the_wrapper_agreement_key_before_verifying() {
    // TRANSPORT.md §13.10.3: the scanner MUST require the wrapper's unsigned agreement key to
    // equal the QR's `initiator_agreement_public_key` (and the pinned key afterwards); it
    // never ignores the copy.
    let (a, b, mut sa, mut sb, w) = setup();
    let mallory = PairIdentity::from_secrets([9; 32], [10; 32], [109; 32], [110; 32]);
    let mut receipt = String::new();
    a.lock_deposit(&w, &mut sa, time, |j| {
        receipt = j.into();
        Ok(())
    })
    .unwrap();
    let with_agreement_key = |wrapper: &str, key: &[u8]| {
        let mut v: serde_json::Value = serde_json::from_str(wrapper).unwrap();
        v["sender_agreement_public_key"] = json!(STANDARD.encode(key));
        serde_json::to_string(&v).unwrap()
    };
    let before = sb.0.clone();
    let swapped = with_agreement_key(&receipt, &mallory.agreement_public());
    assert_eq!(
        b.receive_reply(&swapped, ReplyKind::LockReceipt, &mut sb, time)
            .unwrap_err()
            .0,
        "sender_agreement_key_mismatch"
    );
    assert!(sb.0 == before);
    b.receive_reply(&receipt, ReplyKind::LockReceipt, &mut sb, time)
        .unwrap();
    // Pinned: a later shower message with another agreement key is refused the same way.
    a.approve(&mut sa, time()).unwrap();
    b.approve(&mut sb, time()).unwrap();
    let confirm = a.confirmation(&mut sa, time()).unwrap();
    let before = sb.0.clone();
    let swapped = with_agreement_key(&confirm, &mallory.agreement_public());
    assert_eq!(
        b.receive_reply(&swapped, ReplyKind::Confirm, &mut sb, time)
            .unwrap_err()
            .0,
        "sender_agreement_key_mismatch"
    );
    assert!(sb.0 == before);
    b.receive_reply(&confirm, ReplyKind::Confirm, &mut sb, time)
        .unwrap();
}

#[test]
fn scanner_reports_session_and_deposit_hash_before_the_receipt_tag() {
    // The opener order (TRANSPORT.md §13.10.3 steps 5-7): `session_mismatch`, then
    // `deposit_hash_mismatch`, then the receipt tag as `key_confirmation_mismatch`.
    let (a_id, b_id) = identities();
    let (a, b, mut sa, mut sb, w) = setup();
    a.lock_deposit(&w, &mut sa, time, |_| Ok(())).unwrap();
    let hash = one_scan::FirstContact::parse(&w)
        .unwrap()
        .deposit_binding_hash();
    let zero = STANDARD.encode([0u8; 32]);
    for (session, deposit_hash, reason) in [
        ("another-session", hash.clone(), "session_mismatch"),
        ("one-scan-security", "f".repeat(64), "deposit_hash_mismatch"),
        (
            "one-scan-security",
            hash.clone(),
            "key_confirmation_mismatch",
        ),
    ] {
        let receipt = one_scan::Reply::from_value(
            ReplyKind::LockReceipt,
            &json!({"session_id":session,"accepted_deposit_hash":deposit_hash,"key_confirmation":zero}),
        )
        .unwrap()
        .canonical_bytes()
        .unwrap();
        let wrapper = sealed_wrapper(&a_id, &b_id, &receipt);
        let before = sb.0.clone();
        assert_eq!(
            b.receive_reply(&wrapper, ReplyKind::LockReceipt, &mut sb, time)
                .unwrap_err()
                .0,
            reason
        );
        assert!(sb.0 == before);
    }
}

#[test]
fn senders_truncate_long_display_names_to_256_utf8_bytes() {
    // PROTOCOL.md §8.2: a typed name over 256 bytes is cut at a grapheme cluster boundary
    // before the invite or the deposit is built; receivers would refuse it otherwise.
    let (a_id, b_id) = identities();
    let long = "\u{00e9}".repeat(200); // 400 bytes, 200 two-byte clusters
    let invite = Invite::generate(&a_id, &long, "s-trunc", time(), 300).unwrap();
    let qr = invite.qr_text().unwrap();
    let parsed = Invite::parse_qr(&qr).unwrap();
    let bytes = parsed.canonical_bytes().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["initiator_display_name"], json!("\u{00e9}".repeat(128)));
    let mut store = Store::default();
    let (_, wrapper) = Session::scanner(parsed, b_id, &long, time(), 300, &mut store).unwrap();
    let mailbox = invite.mailbox_id().unwrap();
    let (plain, _) = one_scan::FirstContact::parse(&wrapper)
        .unwrap()
        .open(a_id.agreement_secret(), &mailbox, &a_id.did().unwrap())
        .unwrap();
    let d: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(d["responder_display_name"], json!("\u{00e9}".repeat(128)));
}
