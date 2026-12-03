//! Validated wire values. Decoding is not authentication: only render or act after
//! the enclosing signature, envelope and session checks have succeeded.
use crate::{wire, Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{Map, Value};
use std::collections::HashSet;

/// The wire protocol version this build speaks (Dayward 0.7). `"0.1"` (Dayward 0.6) is refused.
pub const PROTOCOL_VERSION: &str = "0.2";
fn err(reason: &str) -> Error {
    Error(reason.into())
}
fn required<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k).ok_or_else(|| err("malformed_payload"))
}
fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    required(v, k)?
        .as_str()
        .ok_or_else(|| err("malformed_payload"))
}
fn put(m: &mut Map<String, Value>, k: &str, s: &str) {
    m.insert(k.into(), Value::String(s.into()));
}
fn copy_string(m: &mut Map<String, Value>, v: &Value, k: &str) -> Result<()> {
    put(m, k, string(v, k)?);
    Ok(())
}
fn optional_string(m: &mut Map<String, Value>, v: &Value, k: &str) -> Result<()> {
    if let Some(x) = v.get(k).filter(|x| !x.is_null()) {
        put(m, k, x.as_str().ok_or_else(|| err("malformed_payload"))?);
    }
    Ok(())
}
fn date(m: &mut Map<String, Value>, v: &Value, k: &str) -> Result<()> {
    put(m, k, &wire::normalize_timestamp(string(v, k)?)?);
    Ok(())
}
/// The protocol's exact 26-scalar trim set; never normalizes signed text.
pub fn is_trim(c: char) -> bool {
    matches!(c,'\u{9}'..='\u{d}'|'\u{20}'|'\u{85}'|'\u{a0}'|'\u{1680}'|'\u{2000}'..='\u{200b}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}')
}
pub fn has_disallowed_control(s: &str) -> bool {
    s.chars().any(|c| c<'\u{20}' || c=='\u{7f}' || matches!(c,'\u{61c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
/// The `display_name` cap: 256 UTF-8 BYTES (wire 0.2, PROTOCOL.md §8.2), inclusive.
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;
/// A received `display_name` (connect legs 1–2 and both one-scan names): non-empty after the
/// trim, no control or `Bidi_Control` scalar, at most 256 UTF-8 bytes. `invalid_display_name`.
pub fn validate_display_name(s: &str) -> Result<()> {
    if s.trim_matches(is_trim).is_empty()
        || has_disallowed_control(s)
        || s.len() > MAX_DISPLAY_NAME_BYTES
    {
        Err(err("invalid_display_name"))
    } else {
        Ok(())
    }
}
/// What a SENDER puts on the wire for a name a person typed (PROTOCOL.md §8.2): the longest
/// prefix of whole extended grapheme clusters (UAX #29) that fits in 256 UTF-8 bytes, so no
/// emoji sequence, flag or letter-with-marks is cut in half. A shorter name is returned as
/// is. The other `display_name` checks still run on the result.
pub fn truncate_display_name(name: &str) -> &str {
    use unicode_segmentation::UnicodeSegmentation;
    if name.len() <= MAX_DISPLAY_NAME_BYTES {
        return name;
    }
    let mut end = 0;
    for (start, cluster) in name.grapheme_indices(true) {
        let next = start + cluster.len();
        if next > MAX_DISPLAY_NAME_BYTES {
            break;
        }
        end = next;
    }
    &name[..end]
}
pub fn validate_text(s: &str, cap: usize, nonempty: bool, reason: &str) -> Result<()> {
    if (nonempty && s.trim_matches(is_trim).is_empty())
        || has_disallowed_control(s)
        || s.chars().count() > cap
    {
        Err(err(reason))
    } else {
        Ok(())
    }
}
/// A binding hash that is not 64 lowercase hex (PROTOCOL.md §8.11).
fn binding_hash_reason(field: &str) -> &'static str {
    if field == "accept_hash" {
        "invalid_accept_hash"
    } else {
        "invalid_request_hash"
    }
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}
fn bin(m: &mut Map<String, Value>, v: &Value, k: &str, length: Option<usize>) -> Result<Vec<u8>> {
    let b = STANDARD
        .decode(string(v, k)?)
        .map_err(|_| err("malformed_payload"))?;
    if length.is_some_and(|n| b.len() != n) {
        return Err(err("malformed_payload"));
    }
    put(m, k, &STANDARD.encode(&b));
    Ok(b)
}
/// A required standard-base64 field of an exact decoded length; a missing or undecodable
/// field is `malformed_payload`, a wrong length is `reason`.
fn sized(
    m: &mut Map<String, Value>,
    v: &Value,
    k: &str,
    length: usize,
    reason: &str,
) -> Result<Vec<u8>> {
    let b = bin(m, v, k, None)?;
    if b.len() != length {
        return Err(err(reason));
    }
    Ok(b)
}
fn did(m: &mut Map<String, Value>, v: &Value, k: &str, reason: &str) -> Result<()> {
    let s = string(v, k)?;
    crate::crypto::did_decode(s).map_err(|_| err(reason))?;
    put(m, k, s);
    Ok(())
}
fn nonce(m: &mut Map<String, Value>, v: &Value) -> Result<()> {
    let s = string(v, "nonce")?;
    if s.len() != 32 || !s.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err(err("invalid_nonce"));
    }
    put(m, "nonce", &s.to_ascii_lowercase());
    Ok(())
}
fn slot(v: &Value) -> Result<Value> {
    let mut m = Map::new();
    date(&mut m, v, "start")?;
    date(&mut m, v, "end")?;
    if wire::parse_timestamp(m["start"].as_str().unwrap())?
        >= wire::parse_timestamp(m["end"].as_str().unwrap())?
    {
        return Err(err("invalid_slot"));
    }
    Ok(Value::Object(m))
}
/// Parse a numeric integer exactly, without IEEE-754 rounding. The wire field is
/// UInt64-width before its semantic 1..=2 validation.
fn round(v: &Value) -> Result<u64> {
    let n = wire::exact_integer(v).map_err(|_| err("malformed_payload"))?;
    u64::try_from(n).map_err(|_| err("malformed_payload"))
}

/// Immutable validated (but unauthenticated) protocol value.
#[derive(Clone, Debug, PartialEq)]
pub struct WireValue {
    kind: String,
    value: Value,
}
impl WireValue {
    pub fn decode(kind: &str, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            kind: kind.into(),
            value: decode(kind, bytes)?,
        })
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn as_value(&self) -> &Value {
        &self.value
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        wire::canonical_json(&self.value)
    }
}
pub fn decode(kind: &str, bytes: &[u8]) -> Result<Value> {
    normalize(kind, &wire::parse_json(bytes)?)
}
/// Validate and normalize a caller-constructed value. All unknown fields are
/// discarded; incoming signatures MUST instead cover original received bytes.
pub fn normalize(kind: &str, v: &Value) -> Result<Value> {
    if !v.is_object() {
        return Err(err("malformed_payload"));
    }
    let mut m = Map::new();
    match kind {
        "message_header" => {
            for k in ["protocol_version", "context_id", "message_id"] {
                copy_string(&mut m, v, k)?;
            }
            optional_string(&mut m, v, "causation_id")?;
            date(&mut m, v, "sent_at")?;
        }
        "protocol_message" => {
            // The version comes before intent and body_type: a message of another
            // version may carry values of either that this build does not know
            // (MESSAGES.md §9.6). A bare header has no version rule.
            let header = normalize("message_header", required(v, "header")?)?;
            if header["protocol_version"] != PROTOCOL_VERSION {
                return Err(err("unsupported_protocol_version"));
            }
            let intent = string(v, "intent")?;
            if !["meet.invite.v1", "pair.unpair.v1", "thread.message.v1"].contains(&intent) {
                return Err(err("unknown_intent"));
            }
            let body = string(v, "body_type")?;
            if ![
                "proposal",
                "counter",
                "finalize",
                "outcome",
                "connect_request",
                "connect_accept",
                "unpair_notice",
                "ask",
                "tell",
            ]
            .contains(&body)
            {
                return Err(err("unknown_body_type"));
            }
            let matches_intent = match body {
                "ask" | "tell" => intent == "thread.message.v1",
                "unpair_notice" => intent == "pair.unpair.v1",
                _ => intent == "meet.invite.v1",
            };
            if !matches_intent {
                return Err(err("intent_body_mismatch"));
            }
            put(&mut m, "intent", intent);
            put(&mut m, "body_type", body);
            m.insert("header".into(), header);
            m.insert("body".into(), normalize(body, required(v, "body")?)?);
        }
        "proposal" | "counter" => {
            let id = string(v, "proposal_id")?;
            if id.is_empty() {
                return Err(err("invalid_proposal_id"));
            }
            put(&mut m, "proposal_id", id);
            for (k, cap, required) in [
                ("title", 200, true),
                ("location", 500, false),
                ("note", 2000, false),
            ] {
                if required {
                    copy_string(&mut m, v, k)?;
                } else {
                    optional_string(&mut m, v, k)?;
                }
                if let Some(s) = m.get(k).and_then(Value::as_str) {
                    validate_text(s, cap, required, "invalid_text")?;
                }
            }
            let slots = required(v, "slots")?
                .as_array()
                .ok_or_else(|| err("malformed_payload"))?;
            if slots.is_empty() || slots.len() > 5 {
                return Err(err("invalid_slots"));
            }
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for s in slots {
                let s = slot(s)?;
                if !seen.insert(wire::canonical_json(&s)?) {
                    return Err(err("duplicate_slot"));
                }
                out.push(s);
            }
            m.insert("slots".into(), Value::Array(out));
            if kind == "counter" {
                let r = round(required(v, "round")?)?;
                if !(1..=2).contains(&r) {
                    return Err(err("invalid_round"));
                }
                m.insert("round".into(), r.into());
            }
        }
        "finalize" => {
            let id = string(v, "proposal_id")?;
            if id.is_empty() {
                return Err(err("invalid_proposal_id"));
            }
            put(&mut m, "proposal_id", id);
            m.insert("slot".into(), slot(required(v, "slot")?)?);
            nonce(&mut m, v)?;
        }
        "outcome" => {
            let o = string(v, "outcome")?;
            if !["finalized", "declined", "expired", "cancelled"].contains(&o) {
                return Err(err("invalid_outcome"));
            }
            put(&mut m, "outcome", o);
            if o == "finalized" {
                m.insert("slot".into(), slot(required(v, "slot")?)?);
                nonce(&mut m, v)?;
            }
        }
        "connect_request" | "connect_accept" | "connect_ack" => {
            let s = string(v, "session_id")?;
            validate_text(s, 256, true, "invalid_session_id")?;
            put(&mut m, "session_id", s);
            did(&mut m, v, "signing_did", "invalid_signing_did")?;
            if kind != "connect_ack" {
                let s = string(v, "display_name")?;
                validate_display_name(s)?;
                put(&mut m, "display_name", s);
                let b = bin(&mut m, v, "agreement_public_key", Some(32))?;
                crate::crypto::validate_agreement_key(&b)
                    .map_err(|_| err("invalid_agreement_key"))?;
                date(&mut m, v, "sent_at")?;
            }
            if kind == "connect_request" {
                // Leg 1 commits to the initiator's ML-DSA-65 key; it carries no PQ key itself.
                sized(
                    &mut m,
                    v,
                    "initiator_pq_signing_key_commitment",
                    32,
                    "invalid_pq_signing_key_commitment",
                )?;
            } else {
                let k = if kind == "connect_accept" {
                    "request_hash"
                } else {
                    "accept_hash"
                };
                let s = string(v, k)?;
                if !hex(s, 64) {
                    return Err(err(binding_hash_reason(k)));
                }
                put(&mut m, k, s);
                bin(&mut m, v, "key_confirmation", Some(32))?;
                sized(
                    &mut m,
                    v,
                    "pq_carrier_capability",
                    16,
                    "invalid_pq_carrier_capability",
                )?;
                sized(&mut m, v, "pq_carrier_hash", 32, "invalid_pq_carrier_hash")?;
            }
        }
        // The two composite-signed connect PQ carriers (PROTOCOL.md §8.10.1).
        "connect_accept_carrier" | "connect_ack_carrier" => {
            let s = string(v, "session_id")?;
            validate_text(s, 256, true, "invalid_session_id")?;
            put(&mut m, "session_id", s);
            did(&mut m, v, "signing_did", "invalid_signing_did")?;
            let k = if kind == "connect_accept_carrier" {
                "request_hash"
            } else {
                "accept_hash"
            };
            let s = string(v, k)?;
            if !hex(s, 64) {
                return Err(err(binding_hash_reason(k)));
            }
            put(&mut m, k, s);
            sized(
                &mut m,
                v,
                "pq_carrier_capability",
                16,
                "invalid_pq_carrier_capability",
            )?;
            sized(
                &mut m,
                v,
                "pq_signing_public_key",
                1952,
                "invalid_pq_signing_key",
            )?;
            if kind == "connect_accept_carrier" {
                let kem = sized(&mut m, v, "kem_public_key", 1216, "invalid_kem_public_key")?;
                crate::pq::validate_xwing_public_key(&kem)?;
            } else {
                sized(&mut m, v, "kem_ciphertext", 1120, "invalid_kem_ciphertext")?;
            }
        }
        "sealed_envelope" => {
            did(&mut m, v, "sender_did", "invalid_sender_did")?;
            did(&mut m, v, "recipient_did", "invalid_recipient_did")?;
            let s = string(v, "pair_id")?;
            if s.is_empty() || has_disallowed_control(s) {
                return Err(err("invalid_pair_id"));
            }
            put(&mut m, "pair_id", s);
            bin(&mut m, v, "sealed", None)?;
        }
        "signed_envelope"
        | "signed_connect_request"
        | "signed_connect_accept"
        | "signed_connect_ack" => {
            copy_string(&mut m, v, "jws")?;
        }
        "unpair_notice" => {
            if string(v, "kind")? != "rdv-unpair-v1" {
                return Err(err("unpair_kind_mismatch"));
            }
            put(&mut m, "kind", "rdv-unpair-v1");
            copy_string(&mut m, v, "pair_id")?;
            date(&mut m, v, "sent_at")?;
            if string(v, "reason")? != "user_unpaired" {
                return Err(err("invalid_unpair_reason"));
            }
            put(&mut m, "reason", "user_unpaired");
        }
        "ask" | "tell" => {
            let s = string(v, "text")?;
            if has_disallowed_control(s) {
                return Err(err("thread_text_control_character"));
            }
            if s.trim_matches(is_trim).is_empty() {
                return Err(err("thread_text_empty"));
            }
            if s.chars().count() > if kind == "ask" { 2000 } else { 4000 } {
                return Err(err("thread_text_too_long"));
            }
            put(&mut m, "text", s);
            if kind == "ask" && v.get("expires_at").is_some_and(|x| !x.is_null()) {
                date(&mut m, v, "expires_at")?;
                let t = wire::parse_timestamp(m["expires_at"].as_str().unwrap())?;
                if !(1767225600..=4102444800).contains(&t) {
                    return Err(err("thread_expires_at_out_of_range"));
                }
            }
        }
        "time_slot" => return slot(v),
        _ => return Err(err("unknown_wire_type")),
    }
    Ok(Value::Object(m))
}

/// Call only after authenticated-envelope opening, using independently selected
/// mailbox pair context. Does not perform dedupe or side effects.
pub fn verify_unpair_notice(v: &Value, expected_pair: &str) -> Result<()> {
    let v = normalize("unpair_notice", v)?;
    if v["pair_id"].as_str() != Some(expected_pair) {
        return Err(err("unpair_pair_mismatch"));
    }
    let t = wire::parse_timestamp(v["sent_at"].as_str().unwrap())?;
    if !(1767225600..=4102444800).contains(&t) {
        return Err(err("unpair_sent_at_out_of_range"));
    }
    Ok(())
}
