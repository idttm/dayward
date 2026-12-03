//! The shared-vector conformance gate (`cargo run --bin dayward-conformance`).
//!
//! Same contract as every other port's gate on main: the vectors directory comes from
//! the command line or `DAYWARD_VECTORS`; every `*.json` file is loaded and hashed with
//! the framed digest of `tools/interop/pin_vectors.py`; the inventory must hold exactly
//! the fifteen required sets, each non-empty with unique case names; the per-set counts
//! and the digest must equal `Spec/vector_manifest.json` (`DAYWARD_VECTOR_MANIFEST`, or
//! `vector_manifest.json` beside the vectors directory); every case of every set runs
//! through a registered runner. Anything else is not full conformance.
//!
//! A runner separates two failure kinds: a protocol rejection (`Ok(Err(_))`, scored
//! against the case's `expected` and `reason`) and a harness failure (`Err(_)`: an
//! unregistered kind or leg, a malformed vector, a wrong output), which fails the case
//! whatever it expected, so an unknown case can never pass as "rejected".
use crate::{
    connect, crypto, messages,
    one_scan::{self, Deposit, FirstContact, Invite, Reply, ReplyKind},
    pq, transport, wire,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Every set a full run requires, in no particular order.
pub const REQUIRED_SETS: [&str; 15] = [
    "did_key",
    "pair_id",
    "jws",
    "wire_encoding",
    "envelope",
    "key_confirmation",
    "links",
    "relay_http",
    "one_scan",
    "one_scan_receipt",
    "timestamps",
    "mailbox_address",
    "pair_secret",
    "pq_carrier",
    "pq_keys",
];

type Protocol = crate::Result<()>;
type Outcome = std::result::Result<Protocol, String>;
type Runner = fn(&Value) -> Outcome;

/// Unwrap a protocol result, or end the case with that rejection.
macro_rules! p {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        }
    };
}
fn ensure(ok: bool, what: &str) -> std::result::Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("{what} mismatch"))
    }
}
fn s<'a>(c: &'a Value, k: &str) -> std::result::Result<&'a str, String> {
    c.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("vector field {k} missing"))
}
fn b(c: &Value, k: &str) -> std::result::Result<Vec<u8>, String> {
    crypto::b64url_decode(s(c, k)?).map_err(|_| format!("vector field {k} is not base64"))
}
fn key32(c: &Value, k: &str) -> std::result::Result<[u8; 32], String> {
    b(c, k)?
        .try_into()
        .map_err(|_| format!("vector field {k} is not 32 bytes"))
}
fn hx(c: &Value, k: &str) -> std::result::Result<Vec<u8>, String> {
    let h = s(c, k)?;
    if h.len() % 2 != 0 {
        return Err(format!("vector field {k} is not hex"));
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|_| format!("vector field {k} is not hex"))
}
fn seed(c: &Value, k: &str) -> std::result::Result<[u8; 32], String> {
    hx(c, k)?
        .try_into()
        .map_err(|_| format!("vector field {k} is not 32 bytes"))
}
fn i(c: &Value, k: &str) -> std::result::Result<i64, String> {
    c.get(k)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("vector field {k} missing"))
}
fn accept(c: &Value) -> bool {
    c.get("expected").and_then(Value::as_str) == Some("accept")
}

/// The runner registered for a set, or `None` (its cases are then unrun).
pub fn runner(set: &str) -> Option<Runner> {
    Some(match set {
        "did_key" => run_did_key,
        "pair_id" => run_pair_id,
        "jws" => run_jws,
        "wire_encoding" => run_wire_encoding,
        "envelope" => run_envelope,
        "key_confirmation" => run_key_confirmation,
        "links" => run_links,
        "relay_http" => run_relay_http,
        // The receipt set uses the same case kinds as one_scan.
        "one_scan" | "one_scan_receipt" => run_one_scan,
        "timestamps" => run_timestamps,
        "mailbox_address" => run_mailbox_address,
        "pair_secret" => run_pair_secret,
        "pq_carrier" => run_pq_carrier,
        "pq_keys" => run_pq_keys,
        _ => return None,
    })
}

/// Score one case: `Ok(())` when it passed, else why it failed.
pub fn score(c: &Value, outcome: Outcome) -> std::result::Result<(), String> {
    let protocol = outcome?;
    match (c.get("expected").and_then(Value::as_str), protocol) {
        (Some("accept"), Ok(())) => Ok(()),
        (Some("accept"), Err(e)) => Err(format!("rejected a valid input: {e}")),
        (Some("reject"), Ok(())) => Err("accepted an invalid input".into()),
        (Some("reject"), Err(e)) => {
            // Only a JSON Boolean `true` makes the reason advisory.
            if c.get("reason_advisory") == Some(&Value::Bool(true)) {
                return Ok(());
            }
            let want = s(c, "reason")?;
            ensure(e.0 == want, "reason").map_err(|_| format!("reason {} != {want}", e.0))
        }
        _ => Err("expected is neither accept nor reject".into()),
    }
}

fn run_did_key(c: &Value) -> Outcome {
    let key = p!(crypto::did_decode(s(c, "did")?));
    if accept(c) {
        ensure(key.to_vec() == b(c, "public_key_b64")?, "public key")?;
        ensure(p!(crypto::did_encode(&key)) == s(c, "did")?, "did")?;
    }
    Ok(Ok(()))
}
fn run_pair_id(c: &Value) -> Outcome {
    let pair = p!(crypto::pair_id(s(c, "did_a")?, s(c, "did_b")?));
    if accept(c) {
        ensure(pair == s(c, "pair_id_hex")?, "pair id")?;
    }
    Ok(Ok(()))
}
fn run_jws(c: &Value) -> Outcome {
    let purpose = match s(c, "purpose")? {
        "envelope" => crypto::Purpose::Envelope,
        "mandate" => crypto::Purpose::Mandate,
        "connect_request" => crypto::Purpose::ConnectRequest,
        "connect_accept" => crypto::Purpose::ConnectAccept,
        "connect_ack" => crypto::Purpose::ConnectAck,
        "connect_accept_carrier" => crypto::Purpose::ConnectAcceptCarrier,
        "connect_ack_carrier" => crypto::Purpose::ConnectAckCarrier,
        other => return Err(format!("unregistered purpose {other}")),
    };
    let pq_key = match c.get("pq_public_key_b64").and_then(Value::as_str) {
        Some(_) => Some(b(c, "pq_public_key_b64")?),
        None => None,
    };
    let payload = p!(crypto::jws_verify(
        purpose,
        s(c, "compact_jws")?,
        &b(c, "public_key_b64")?,
        pq_key.as_deref()
    ));
    if accept(c) {
        ensure(payload == b(c, "payload_b64")?, "payload")?;
        ensure(
            purpose.header() == s(c, "protected_header_utf8")?.as_bytes(),
            "protected header",
        )?;
        let alg = if purpose.is_composite() {
            pq::COMPOSITE_ALG
        } else {
            "EdDSA"
        };
        ensure(alg == s(c, "alg")?, "alg")?;
    }
    Ok(Ok(()))
}
fn run_wire_encoding(c: &Value) -> Outcome {
    let value = p!(messages::decode(
        s(c, "type")?,
        s(c, "input_json_utf8")?.as_bytes()
    ));
    if accept(c) {
        let canonical = p!(wire::canonical_json(&value));
        ensure(
            canonical == s(c, "canonical_json_utf8")?.as_bytes(),
            "canonical json",
        )?;
    }
    Ok(Ok(()))
}
fn run_envelope(c: &Value) -> Outcome {
    let e = p!(crypto::SealedEnvelope::from_json(
        s(c, "sealed_envelope_json_utf8")?.as_bytes()
    ));
    let secret;
    let private;
    let sender;
    let key = match s(c, "key_source")? {
        "pair_secret" => {
            secret = p!(pq::PairSecret::from_bytes(&b(c, "pair_secret_b64")?));
            crypto::KeySource::PairSecret(&secret)
        }
        "bootstrap_x25519" => {
            private = key32(c, "recipient_agreement_private_key_b64")?;
            sender = b(c, "sender_agreement_public_key_b64")?;
            crypto::KeySource::X25519 {
                own_private: &private,
                peer_agreement: &sender,
            }
        }
        other => return Err(format!("unregistered key_source {other}")),
    };
    let plaintext = p!(e.open(
        key,
        s(c, "pair_id")?,
        c.get("expected_recipient_did").and_then(Value::as_str),
    ));
    if accept(c) {
        ensure(plaintext == b(c, "plaintext_b64")?, "plaintext")?;
        ensure(
            p!(crypto::envelope_aad(&e.sender_did, &e.recipient_did)) == b(c, "aad_b64")?,
            "aad",
        )?;
        ensure(
            p!(key.derive(s(c, "pair_id")?)).as_ref() == b(c, "derived_key_b64")?.as_slice(),
            "derived key",
        )?;
    }
    Ok(Ok(()))
}
fn transcript(
    c: &Value,
    leg: crypto::ConfirmationLeg,
) -> std::result::Result<crypto::Transcript, String> {
    Ok(crypto::Transcript {
        leg,
        session_id: s(c, "session_id")?.into(),
        binding_hash: s(c, "binding_hash")?.into(),
        initiator_did: s(c, "initiator_did")?.into(),
        initiator_agreement_key: b(c, "initiator_agreement_public_key_b64")?,
        responder_did: s(c, "responder_did")?.into(),
        responder_agreement_key: b(c, "responder_agreement_public_key_b64")?,
    })
}
fn run_key_confirmation(c: &Value) -> Outcome {
    // A leg this runner does not know is a harness failure, never a quiet `Ack`.
    let leg = match s(c, "leg")? {
        "accept" => crypto::ConfirmationLeg::Accept,
        "ack" => crypto::ConfirmationLeg::Ack,
        other => return Err(format!("unregistered key_confirmation leg {other}")),
    };
    let t = transcript(c, leg)?;
    let tag = b(c, "tag_b64")?;
    if leg.uses_pair_secret() {
        // Leg 3 (wire 0.2): keyed from the PairSecret.
        let secret = p!(pq::PairSecret::from_bytes(&b(c, "pair_secret_b64")?));
        let source = crypto::KeySource::PairSecret(&secret);
        p!(t.verify(source, &tag));
        if accept(c) {
            ensure(p!(t.bytes()) == b(c, "transcript_b64")?, "transcript")?;
            ensure(p!(t.tag(source)).to_vec() == tag, "tag")?;
            ensure(leg.label() == s(c, "label_utf8")?, "label")?;
            ensure(
                p!(crypto::pair_confirmation_key(&secret, &t.session_id)).as_ref()
                    == b(c, "confirmation_key_b64")?.as_slice(),
                "confirmation key",
            )?;
            ensure(
                p!(crypto::lp32(&[b"dayward/kc/v2", t.session_id.as_bytes()]))
                    == b(c, "hkdf_info_b64")?,
                "hkdf info",
            )?;
            ensure(pq::PAIR_SECRET_SALT == s(c, "hkdf_salt_utf8")?, "hkdf salt")?;
        }
    } else {
        // Leg 2: X25519-keyed (`rdv-kc-v1`).
        let private = key32(c, "my_agreement_private_key_b64")?;
        let peer = b(c, "peer_agreement_public_key_b64")?;
        let source = crypto::KeySource::X25519 {
            own_private: &private,
            peer_agreement: &peer,
        };
        p!(t.verify(source, &tag));
        if accept(c) {
            ensure(p!(t.bytes()) == b(c, "transcript_b64")?, "transcript")?;
            ensure(p!(t.tag(source)).to_vec() == tag, "tag")?;
            ensure(leg.label() == s(c, "label_utf8")?, "label")?;
            // The HKDF step on its own, where the case publishes it (`rdv-kc-v1`).
            if c.get("confirmation_key_b64").is_some() {
                ensure(
                    p!(crypto::confirmation_key(&private, &peer, &t.session_id)).as_ref()
                        == b(c, "confirmation_key_b64")?.as_slice(),
                    "confirmation key",
                )?;
                ensure(
                    p!(crypto::lp32(&[b"rdv-kc-v1", t.session_id.as_bytes()]))
                        == b(c, "hkdf_info_b64")?,
                    "hkdf info",
                )?;
                ensure(
                    s(c, "hkdf_salt_utf8")? == "rendezvous-connect-confirm-v1",
                    "hkdf salt",
                )?;
            }
        }
    }
    Ok(Ok(()))
}
fn repeated(c: &Value, plain: &str, repeat: &str) -> std::result::Result<String, String> {
    if let Some(v) = c.get(plain).and_then(Value::as_str) {
        return Ok(v.to_owned());
    }
    let r = c
        .get(repeat)
        .ok_or_else(|| format!("vector field {plain} missing"))?;
    let count = r
        .get("count")
        .and_then(Value::as_u64)
        .ok_or("repeat count missing")?;
    Ok(format!(
        "{}{}",
        r.get("prefix").and_then(Value::as_str).unwrap_or(""),
        s(r, "unit")?.repeat(count as usize)
    ))
}
fn run_links(c: &Value) -> Outcome {
    use transport::LinkKind;
    // The link host the vectors use. A client configures its own.
    let policy = transport::LinkPolicy::new(&["share.example.com"])
        .map_err(|e| format!("link policy: {e}"))?;
    let raw = repeated(c, "url", "url_repeat")?;
    let kind = if raw.contains("/connect-accept/") {
        LinkKind::ConnectAccept
    } else if raw.contains("/connect-ack/") {
        LinkKind::ConnectAck
    } else if raw.contains("/connect/") {
        LinkKind::ConnectRequest
    } else {
        LinkKind::Invite
    };
    // The vectors' fixed "now" (2026-08-02T12:34:56Z).
    p!(transport::parse_link(&raw, kind, &policy, 1_785_674_096));
    if accept(c) {
        let untrusted = p!(transport::parse_untrusted_link(&raw, kind, &policy));
        let rebuilt = p!(transport::build_link(
            kind,
            &untrusted.segment,
            &untrusted.payload,
            &policy
        ));
        ensure(rebuilt == raw, "rebuilt link")?;
        if let Some(n) = c.get("url_utf8_bytes").and_then(Value::as_u64) {
            ensure(raw.len() as u64 == n, "url length")?;
            ensure(raw.len() <= transport::MAX_CONNECT_LINK_BYTES, "link cap")?;
        }
        if kind != LinkKind::Invite {
            ensure(
                untrusted.jws().ok() == Some(s(c, "payload_jws")?),
                "payload jws",
            )?;
        }
        if c.get("carrier_b64u").is_some() {
            let carrier = String::from_utf8(b(c, "carrier_b64u")?)
                .map_err(|_| "carrier is not UTF-8".to_string())?;
            ensure(
                carrier.len() as u64 == c["carrier_bytes"].as_u64().unwrap_or(0),
                "carrier bytes",
            )?;
            ensure(
                pq::hex(&pq::carrier_hash(carrier.as_bytes())) == s(c, "carrier_hash_hex")?,
                "carrier hash",
            )?;
            ensure(
                pq::carrier_message_id(carrier.as_bytes()) == s(c, "carrier_message_id")?,
                "carrier message id",
            )?;
            let leg = p!(connect::VerifiedLeg::from_link(
                &raw,
                kind,
                &policy,
                1_785_674_096
            ));
            let capability = {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(s(leg.value(), "pq_carrier_capability")?)
                    .map_err(|_| "pq_carrier_capability is not base64".to_string())?
            };
            ensure(
                p!(pq::carrier_mailbox(&capability)) == s(c, "carrier_mailbox")?,
                "carrier mailbox",
            )?;
            // Leg 3's commitment is the one leg 1 signed; the case carries it
            // (`leg1_initiator_pq_signing_key_commitment_b64`), so §8.10.3 step 6 is checked
            // against leg 1's value, never against the carrier's own key.
            let commitment = if kind == LinkKind::ConnectAck {
                Some(b(c, "leg1_initiator_pq_signing_key_commitment_b64")?)
            } else {
                None
            };
            p!(connect::verify_carrier(
                &leg,
                &[carrier],
                commitment.as_deref()
            ));
        }
    }
    Ok(Ok(()))
}
fn run_relay_http(c: &Value) -> Outcome {
    match s(c, "kind")? {
        "append_request_encode" => {
            let bytes = p!(transport::append_request(
                s(c, "message_id")?,
                s(c, "body")?
            ));
            ensure(bytes == s(c, "json_utf8")?.as_bytes(), "append request")?;
        }
        "append_response_decode" => {
            let r = p!(transport::parse_append_response(
                s(c, "json_utf8")?.as_bytes()
            ));
            ensure(r.seq == i(c, "expected_seq")?, "seq")?;
            ensure(
                Some(r.duplicate) == c.get("expected_duplicate").and_then(Value::as_bool),
                "duplicate",
            )?;
        }
        "cursor" => {
            let page = p!(transport::parse_page(s(c, "json_utf8")?.as_bytes(), 500));
            let want = c
                .get("expected_next_cursor")
                .and_then(Value::as_i64)
                .map(transport::CursorAdvance::Advanced)
                .unwrap_or(transport::CursorAdvance::CaughtUp);
            ensure(
                transport::next_cursor(&page, i(c, "current_cursor")?) == want,
                "next cursor",
            )?;
        }
        "error_mapping" => {
            let retry = c
                .get("retry_after_seconds")
                .and_then(Value::as_i64)
                .map(|n| n.to_string());
            let status = c
                .get("status_code")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("status_code missing")?;
            let r = transport::classify_error(
                status,
                c.get("body_json_utf8")
                    .and_then(Value::as_str)
                    .map(str::as_bytes),
                retry.as_deref(),
            );
            ensure(r.code == s(c, "expected_case")?, "error case")?;
            if let Some(n) = c
                .get("expected_retry_after_seconds")
                .and_then(Value::as_u64)
            {
                ensure(r.retry_after_seconds == Some(n), "retry after")?;
            }
        }
        "preflight" => {
            let value = repeated(c, "value", "value_repeat")?;
            p!(match s(c, "field")? {
                "pair_id" => transport::preflight_pair_id(&value),
                "message_id" => transport::preflight_message_id(&value),
                "body" => transport::preflight_body(&value),
                other => return Err(format!("unregistered preflight field {other}")),
            });
        }
        other => return Err(format!("unregistered relay_http kind {other}")),
    }
    Ok(Ok(()))
}
fn one_scan_leg(name: &str) -> std::result::Result<crypto::ConfirmationLeg, String> {
    Ok(match name {
        "one_scan_deposit" => crypto::ConfirmationLeg::OneScanDeposit,
        "one_scan_claim" => crypto::ConfirmationLeg::OneScanClaim,
        "one_scan_decline" => crypto::ConfirmationLeg::OneScanDecline,
        "one_scan_receipt" => crypto::ConfirmationLeg::OneScanReceipt,
        "check_code" => crypto::ConfirmationLeg::CheckCode,
        other => return Err(format!("unregistered one_scan leg {other}")),
    })
}
fn run_one_scan(c: &Value) -> Outcome {
    let kind = s(c, "kind")?;
    let canonical = match kind {
        "mailbox_derivation" => {
            let mailbox = p!(one_scan::mailbox_id(&b(c, "capability_b64")?));
            ensure(mailbox == s(c, "mailbox_id_hex")?, "mailbox")?;
            None
        }
        "invite_canonical_encoding" => Some(p!(
            p!(Invite::parse(&b(c, "input_json_b64")?)).canonical_bytes()
        )),
        "deposit_canonical_encoding" => Some(p!(
            p!(Deposit::parse(&b(c, "input_json_b64")?)).canonical_bytes()
        )),
        "confirm_canonical_encoding"
        | "decline_canonical_encoding"
        | "receipt_canonical_encoding" => {
            let reply = match kind {
                "confirm_canonical_encoding" => ReplyKind::Confirm,
                "decline_canonical_encoding" => ReplyKind::Decline,
                _ => ReplyKind::LockReceipt,
            };
            Some(p!(
                p!(Reply::parse(reply, &b(c, "input_json_b64")?)).canonical_bytes()
            ))
        }
        "first_contact_canonical_encoding" => {
            Some(p!(
                p!(FirstContact::parse(&b(c, "input_json_b64")?)).canonical_bytes()
            ))
        }
        "qr_code" => {
            let invite = p!(Invite::parse_qr(s(c, "qr_text")?));
            ensure(
                p!(invite.payload_bytes()) == b(c, "canonical_bytes_b64")?,
                "raw QR bytes",
            )?;
            ensure(p!(invite.qr_text()) == s(c, "qr_text")?, "QR text")?;
            Some(p!(invite.canonical_bytes()))
        }
        "check_code_digits" => {
            let code = p!(one_scan::check_code_digits(&b(c, "material_b64")?));
            ensure(code == s(c, "check_code")?, "check code")?;
            None
        }
        "deposit_binding_hash" => {
            for field in ["wrapper_json_b64", "reserialized_wrapper_json_b64"] {
                let bytes = b(c, field)?;
                let hash = p!(one_scan::deposit_binding_hash(&bytes));
                ensure(hash == s(c, "deposit_hash_hex")?, "deposit hash")?;
                let typed = p!(FirstContact::parse(&bytes)).deposit_binding_hash();
                ensure(typed == hash, "typed deposit hash")?;
            }
            None
        }
        "key_confirmation" => {
            let leg = one_scan_leg(s(c, "leg")?)?;
            let t = transcript(c, leg)?;
            let tag = b(c, "tag_b64")?;
            if leg.uses_pair_secret() {
                // The claim (wire 0.2): keyed from the PairSecret.
                let secret = p!(pq::PairSecret::from_bytes(&b(c, "pair_secret_b64")?));
                let source = crypto::KeySource::PairSecret(&secret);
                p!(t.verify(source, &tag));
                if accept(c) {
                    ensure(p!(t.tag(source)).to_vec() == tag, "tag")?;
                }
            } else {
                let private = key32(c, "my_agreement_private_key_b64")?;
                let peer = match c.get("wrong_peer_agreement_public_key_b64") {
                    Some(_) => b(c, "wrong_peer_agreement_public_key_b64")?,
                    None => b(c, "peer_agreement_public_key_b64")?,
                };
                let source = crypto::KeySource::X25519 {
                    own_private: &private,
                    peer_agreement: &peer,
                };
                p!(t.verify(source, &tag));
                if accept(c) {
                    ensure(p!(t.tag(source)).to_vec() == tag, "tag")?;
                }
            }
            if let Some(code) = c.get("check_code").and_then(Value::as_str) {
                ensure(
                    p!(one_scan::check_code_digits(&b(c, "tag_b64")?)) == code,
                    "check code",
                )?;
            }
            None
        }
        other => return Err(format!("unregistered one_scan kind {other}")),
    };
    if let (Some(bytes), true) = (canonical, accept(c)) {
        ensure(bytes == b(c, "canonical_bytes_b64")?, "canonical bytes")?;
    }
    Ok(Ok(()))
}
fn run_mailbox_address(c: &Value) -> Outcome {
    let pair = s(c, "pair_id")?;
    let address = p!(pq::mailbox_address(&b(c, "pair_secret_b64")?, pair));
    if accept(c) {
        ensure(address == s(c, "mailbox_address")?, "mailbox address")?;
        let info = [pq::MAILBOX_ADDRESS_INFO_PREFIX, pair].concat();
        ensure(info == s(c, "hkdf_info_utf8")?, "hkdf info")?;
        let secret = p!(pq::PairSecret::from_bytes(&b(c, "pair_secret_b64")?));
        ensure(
            p!(secret.mailbox_address(pair)) == address,
            "typed mailbox address",
        )?;
    }
    Ok(Ok(()))
}
fn run_pair_secret(c: &Value) -> Outcome {
    let z = hx(c, "z_hex")?;
    let ss = hx(c, "ss_hex")?;
    let pair = s(c, "pair_id")?;
    let transcript = hx(c, "transcript_hex")?;
    let secret = p!(pq::derive_pair_secret(&z, &ss, pair, &transcript));
    if accept(c) {
        ensure(
            secret.as_bytes().to_vec() == hx(c, "pair_secret_hex")?,
            "pair secret",
        )?;
        ensure(pq::PAIR_SECRET_SALT == s(c, "hkdf_salt_utf8")?, "hkdf salt")?;
        ensure(
            p!(pq::pair_secret_info(pair, &transcript)) == hx(c, "hkdf_info_hex")?,
            "hkdf info",
        )?;
        ensure(
            Sha256::digest(&transcript).to_vec() == hx(c, "transcript_sha256_hex")?,
            "transcript hash",
        )?;
        // Rebuild the transcript from its named fields through the typed API.
        let fields = c
            .get("transcript_fields")
            .and_then(Value::as_array)
            .ok_or("transcript_fields missing")?;
        let mut named = BTreeMap::new();
        for f in fields {
            named.insert(s(f, "name")?.to_owned(), hx(f, "hex")?);
        }
        let field = |k: &str| {
            named
                .get(k)
                .cloned()
                .ok_or_else(|| format!("transcript field {k} missing"))
        };
        let text = |k: &str| -> std::result::Result<String, String> {
            String::from_utf8(field(k)?).map_err(|_| format!("transcript field {k} not UTF-8"))
        };
        let parties = pq::PairSecretParties {
            initiator_did: text("initiator_did")?,
            initiator_agreement_key: field("initiator_agreement_public_key")?,
            initiator_pq_signing_key: field("initiator_pq_signing_public_key")?,
            responder_did: text("responder_did")?,
            responder_agreement_key: field("responder_agreement_public_key")?,
            responder_pq_signing_key: field("responder_pq_signing_public_key")?,
            responder_kem_public_key: field("responder_kem_public_key")?,
        };
        let carriers = if named.contains_key("accept_carrier_capability") {
            Some(pq::ConnectCarrierBinding {
                accept_capability: field("accept_carrier_capability")?
                    .try_into()
                    .map_err(|_| "accept capability length")?,
                accept_hash: field("accept_carrier_hash")?
                    .try_into()
                    .map_err(|_| "accept hash length")?,
                ack_capability: field("ack_carrier_capability")?
                    .try_into()
                    .map_err(|_| "ack capability length")?,
                ack_hash: field("ack_carrier_hash")?
                    .try_into()
                    .map_err(|_| "ack hash length")?,
            })
        } else {
            None
        };
        let rebuilt = p!(parties.transcript(&field("kem_ciphertext")?, carriers.as_ref()));
        ensure(rebuilt == transcript, "typed transcript")?;
        ensure(
            p!(pq::pq_signing_key_commitment(
                &parties.initiator_pq_signing_key
            ))
            .to_vec()
                == field("initiator_pq_signing_key_commitment")?,
            "commitment field",
        )?;
    }
    Ok(Ok(()))
}
fn run_pq_carrier(c: &Value) -> Outcome {
    if c.get("capability_hex").is_some() {
        let mailbox = p!(pq::carrier_mailbox(&hx(c, "capability_hex")?));
        if accept(c) {
            ensure(mailbox == s(c, "mailbox")?, "carrier mailbox")?;
        }
        return Ok(Ok(()));
    }
    let mut candidates = Vec::new();
    for x in c
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or("candidates missing")?
    {
        candidates.push(if x.get("hex").is_some() {
            hx(x, "hex")?
        } else {
            let count = x
                .get("repeat_count")
                .and_then(Value::as_u64)
                .ok_or("repeat_count missing")?;
            s(x, "repeat_unit_utf8")?
                .repeat(count as usize)
                .into_bytes()
        });
    }
    let index = p!(pq::select_carrier(
        &candidates,
        &hx(c, "expected_hash_hex")?
    ));
    if accept(c) {
        ensure(
            Some(index as u64) == c["selected_index"].as_u64(),
            "selected index",
        )?;
    }
    Ok(Ok(()))
}
fn run_pq_keys(c: &Value) -> Outcome {
    match s(c, "kind")? {
        "mldsa65_keygen" => ensure(
            pq::mldsa65_public_key(&seed(c, "seed_hex")?) == hx(c, "public_key_hex")?,
            "ML-DSA-65 public key",
        )?,
        "xwing_keygen" => ensure(
            pq::xwing_public_key(&seed(c, "seed_hex")?) == hx(c, "public_key_hex")?,
            "X-Wing public key",
        )?,
        // The FIPS 203 modulus check on the ML-KEM part (PROTOCOL.md §3.6).
        "xwing_public_key_check" => {
            p!(pq::validate_xwing_public_key(&hx(c, "public_key_hex")?));
        }
        "xwing_decapsulate" => {
            let ss = p!(pq::xwing_decapsulate(
                &seed(c, "seed_hex")?,
                &hx(c, "ciphertext_hex")?
            ));
            ensure(
                ss.to_vec() == hx(c, "shared_secret_hex")?,
                "X-Wing shared secret",
            )?;
        }
        "composite_signature" => {
            let ed_seed = seed(c, "ed25519_seed_hex")?;
            let ml_seed = seed(c, "mldsa65_seed_hex")?;
            let ed_pk: [u8; 32] = ed25519_dalek::SigningKey::from_bytes(&ed_seed)
                .verifying_key()
                .to_bytes();
            ensure(
                ed_pk.to_vec() == hx(c, "ed25519_public_key_hex")?,
                "Ed25519 key",
            )?;
            let ml_pk = pq::mldsa65_public_key(&ml_seed);
            ensure(ml_pk == hx(c, "mldsa65_public_key_hex")?, "ML-DSA-65 key")?;
            ensure(pq::COMPOSITE_LABEL == s(c, "label_utf8")?, "label")?;
            ensure(
                pq::COMPOSITE_LABEL.as_bytes() == hx(c, "mldsa65_context_hex")?.as_slice(),
                "ML-DSA context",
            )?;
            let input = s(c, "signing_input_utf8")?.as_bytes();
            ensure(
                p!(pq::composite_message(&ed_pk, &ml_pk, input)) == hx(c, "m_prime_hex")?,
                "M'",
            )?;
            p!(pq::composite_verify(
                &ed_pk,
                &ml_pk,
                input,
                &hx(c, "signature_hex")?
            ));
            // A fresh (hedged) signature from the same seeds verifies too.
            let fresh = p!(pq::composite_sign(&ed_seed, &ml_seed, input));
            p!(pq::composite_verify(&ed_pk, &ml_pk, input, &fresh));
        }
        other => return Err(format!("unregistered pq_keys kind {other}")),
    }
    Ok(Ok(()))
}
fn run_timestamps(c: &Value) -> Outcome {
    let input = s(c, "input")?;
    // The same grammar through a real wire decoder: the two paths must agree.
    let header =
        json!({"protocol_version":"0.1","context_id":"c","message_id":"m","sent_at":input});
    let via_wire = messages::normalize("message_header", &header);
    let seconds = match wire::parse_timestamp(input) {
        Ok(n) => n,
        Err(e) => {
            ensure(
                via_wire.is_err(),
                "wire decoder accepted what the parser refused",
            )?;
            return Ok(Err(e));
        }
    };
    let canonical = p!(wire::format_timestamp(seconds));
    ensure(seconds == i(c, "epoch_seconds")?, "epoch seconds")?;
    ensure(
        p!(wire::normalize_timestamp(input)) == canonical,
        "normalized form",
    )?;
    let decoded = p!(via_wire);
    ensure(
        decoded["sent_at"] == canonical.as_str(),
        "wire decoder form",
    )?;
    Ok(Ok(()))
}

/// Pass/fail counts for one set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetTally {
    pub set: String,
    pub file: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub unrun: usize,
}
/// The result of one gate run. `full_conformance` is the only verdict.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub sets: Vec<SetTally>,
    pub vectors_sha256: String,
    /// Inventory and manifest failures; any one of them denies full conformance.
    pub errors: Vec<String>,
    /// Names of failed cases (`set/case: why`). Never contains key material.
    pub failures: Vec<String>,
    pub manifest_pinned: bool,
}
impl Report {
    pub fn totals(&self) -> (usize, usize, usize, usize) {
        self.sets.iter().fold((0, 0, 0, 0), |t, s| {
            (t.0 + s.total, t.1 + s.passed, t.2 + s.failed, t.3 + s.unrun)
        })
    }
    pub fn full_conformance(&self) -> bool {
        let (total, passed, failed, unrun) = self.totals();
        self.errors.is_empty()
            && self.manifest_pinned
            && !self.vectors_sha256.is_empty()
            && total > 0
            && passed == total
            && failed == 0
            && unrun == 0
    }
    /// The `DAYWARD_RECEIPT` JSON object, the schema every port's gate prints.
    pub fn receipt(&self) -> Value {
        let (total, passed, failed, unrun) = self.totals();
        let full = self.full_conformance();
        json!({
            "schema": "dayward-conformance-gate/v1",
            "language": "rust",
            "profile": "full",
            "scope": "profile",
            "ok": full,
            "full_conformance": full,
            "application_readiness": "not_assessed",
            "vectors_sha256": self.vectors_sha256,
            "totals": {"total": total, "passed": passed, "failed": failed, "unrun": unrun},
            "sets": self.sets.iter().map(|s| json!({
                "set": s.set, "total": s.total, "passed": s.passed,
                "failed": s.failed, "unrun": s.unrun,
            })).collect::<Vec<_>>(),
        })
    }
}

/// `DAYWARD_VECTOR_MANIFEST`, else `vector_manifest.json` beside the vectors directory.
pub fn manifest_path(vectors: &Path, env_override: Option<PathBuf>) -> PathBuf {
    env_override.unwrap_or_else(|| {
        let absolute = std::fs::canonicalize(vectors).unwrap_or_else(|_| vectors.to_path_buf());
        absolute
            .parent()
            .map(|p| p.join("vector_manifest.json"))
            .unwrap_or_else(|| PathBuf::from("vector_manifest.json"))
    })
}

/// Run the gate over `vectors`, comparing with the manifest at `manifest`.
pub fn run(vectors: &Path, manifest: &Path) -> Report {
    let mut report = Report::default();
    let mut files = match std::fs::read_dir(vectors) {
        Ok(entries) => entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
            .collect::<Vec<_>>(),
        Err(_) => {
            report.errors.push("vectors directory unreadable".into());
            return report;
        }
    };
    files.sort_by(|a, b| {
        let name = |p: &PathBuf| p.file_name().map(|n| n.as_encoded_bytes().to_vec());
        name(a).cmp(&name(b))
    });
    let mut digest = Sha256::new();
    let mut loaded: Vec<(String, String, Vec<Value>)> = Vec::new();
    let mut names = BTreeSet::new();
    for path in &files {
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(_) => {
                report.errors.push(format!("{file}: unreadable"));
                continue;
            }
        };
        for part in [file.as_bytes(), raw.as_slice()] {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part);
        }
        let document: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                report.errors.push(format!("{file}: not JSON"));
                continue;
            }
        };
        let set = document
            .get("vector_set")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let cases = document
            .get("cases")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if set.is_empty() {
            report.errors.push(format!("{file}: no vector_set name"));
            continue;
        }
        if !names.insert(set.clone()) {
            report.errors.push(format!("duplicate vector set {set}"));
        }
        if cases.is_empty() {
            report.errors.push(format!("empty vector set {set}"));
        }
        let mut case_names = BTreeSet::new();
        for case in &cases {
            match case.get("name").and_then(Value::as_str) {
                Some(n) if !n.is_empty() && case_names.insert(n.to_owned()) => {}
                _ => report
                    .errors
                    .push(format!("{set}: empty or duplicate case name")),
            }
        }
        loaded.push((set, file, cases));
    }
    for required in REQUIRED_SETS {
        if !names.contains(required) {
            report
                .errors
                .push(format!("missing required set {required}"));
        }
    }
    report.vectors_sha256 = format!("{:x}", digest.finalize());
    check_manifest(&mut report, manifest, &loaded);
    for (set, file, cases) in loaded {
        let mut tally = SetTally {
            set: set.clone(),
            file,
            total: cases.len(),
            ..SetTally::default()
        };
        match runner(&set) {
            None => {
                tally.unrun = cases.len();
                report
                    .errors
                    .push(format!("no runner registered for set {set}"));
            }
            Some(run_case) => {
                for case in &cases {
                    match score(case, run_case(case)) {
                        Ok(()) => tally.passed += 1,
                        Err(why) => {
                            tally.failed += 1;
                            let name = case.get("name").and_then(Value::as_str).unwrap_or("?");
                            report.failures.push(format!("{set}/{name}: {why}"));
                        }
                    }
                }
            }
        }
        report.sets.push(tally);
    }
    report
}

fn check_manifest(report: &mut Report, path: &Path, loaded: &[(String, String, Vec<Value>)]) {
    let manifest: Value = match std::fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
    {
        Some(v) => v,
        None => {
            report
                .errors
                .push("vector manifest missing or unreadable".into());
            return;
        }
    };
    let pinned: BTreeMap<String, u64> = manifest
        .get("sets")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_u64().map(|n| (k.clone(), n)))
                .collect()
        })
        .unwrap_or_default();
    let before = report.errors.len();
    if pinned.len() != loaded.len() {
        report.errors.push(format!(
            "vector sets differ from the pinned manifest: {} loaded, {} pinned",
            loaded.len(),
            pinned.len()
        ));
    }
    for (set, _, cases) in loaded {
        match pinned.get(set) {
            Some(&n) if n == cases.len() as u64 => {}
            other => report.errors.push(format!(
                "{set}: {} cases, manifest pins {}",
                cases.len(),
                other.map_or("none".into(), |n| n.to_string())
            )),
        }
    }
    if manifest.get("vectors_sha256").and_then(Value::as_str) != Some(&report.vectors_sha256) {
        report
            .errors
            .push("vectors_sha256 differs from the pinned manifest".into());
    }
    report.manifest_pinned = report.errors.len() == before;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_leg_fails_even_when_the_case_expects_a_rejection() {
        let case = json!({"name":"x","expected":"reject","reason":"key_confirmation_mismatch",
            "reason_advisory":true,"leg":"future_leg"});
        assert!(score(&case, run_key_confirmation(&case)).is_err());
        let case = json!({"name":"x","expected":"reject","reason_advisory":true,
            "kind":"key_confirmation","leg":"future_leg"});
        assert!(score(&case, run_one_scan(&case)).is_err());
        let case = json!({"name":"x","expected":"reject","reason_advisory":true,"kind":"future"});
        assert!(score(&case, run_one_scan(&case)).is_err());
        assert!(score(&case, run_relay_http(&case)).is_err());
    }
    #[test]
    fn only_a_boolean_true_makes_a_reason_advisory() {
        let rejected: Outcome = Ok(Err(crate::Error("some_other_reason".into())));
        for advisory in [json!(1), json!("true"), json!(false)] {
            let case = json!({"expected":"reject","reason":"wanted","reason_advisory":advisory});
            assert!(score(&case, rejected.clone()).is_err(), "{advisory}");
        }
        let case = json!({"expected":"reject","reason":"wanted","reason_advisory":true});
        assert!(score(&case, rejected).is_ok());
    }
    #[test]
    fn timestamp_grammar_boundaries() {
        assert_eq!(
            wire::format_timestamp(wire::MIN_TIMESTAMP_SECONDS).unwrap(),
            "0001-01-01T00:00:00Z"
        );
        assert_eq!(
            wire::format_timestamp(wire::MAX_TIMESTAMP_SECONDS).unwrap(),
            "9999-12-31T23:59:59Z"
        );
        assert!(wire::format_timestamp(wire::MAX_TIMESTAMP_SECONDS + 1).is_err());
        assert_eq!(wire::parse_timestamp("1969-12-31T23:59:59.5Z").unwrap(), -1);
    }
}
