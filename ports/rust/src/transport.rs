//! Human-carried links and the untrusted, bounded HTTPS mailbox binding.
//!
//! Mailbox metadata never authenticates a message. A held cursor does not discard
//! its message bodies: authenticate and deduplicate them before any side effect.
use crate::{Error, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use url::Url;

pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_FRAGMENT_BYTES: usize = 32_768;
pub const MAX_PAYLOAD_BYTES: usize = 24_576;
/// Every connect link is at most this many UTF-8 bytes (TRANSPORT.md §14.4): a sender MUST
/// NOT build a longer one and a receiver refuses one before decoding (§14.3 step 5); both
/// report `link_too_long`.
pub const MAX_CONNECT_LINK_BYTES: usize = 1_536;
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_CURSOR_JUMP: i64 = 1_000_000;
fn err(s: &str) -> Error {
    Error(s.into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Invite,
    ConnectRequest,
    ConnectAccept,
    ConnectAck,
}
impl LinkKind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Invite => "i",
            Self::ConnectRequest => "connect",
            Self::ConnectAccept => "connect-accept",
            Self::ConnectAck => "connect-ack",
        }
    }
}
#[derive(Clone, Debug)]
pub struct LinkPolicy {
    hosts: Vec<String>,
    pub max_age_seconds: i64,
    pub future_skew_seconds: i64,
}
impl LinkPolicy {
    /// Hosts must be configured independently of received links; no ports/userinfo.
    pub fn new(hosts: &[&str]) -> Result<Self> {
        if hosts.is_empty() {
            return Err(err("empty_host_allowlist"));
        }
        let mut names = Vec::new();
        for h in hosts {
            let u = Url::parse(&format!("https://{h}/")).map_err(|_| err("invalid_host"))?;
            if h.is_empty()
                || u.host_str() != Some(*h)
                || u.port().is_some()
                || !u.username().is_empty()
                || u.password().is_some()
                || u.path() != "/"
                || u.query().is_some()
                || u.fragment().is_some()
            {
                return Err(err("invalid_host"));
            }
            names.push((*h).to_owned());
        }
        Ok(Self {
            hosts: names,
            max_age_seconds: 72 * 3600,
            future_skew_seconds: 300,
        })
    }
}
fn context_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn uuid_ok(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn segment_check(kind: LinkKind, s: &str) -> Result<()> {
    if kind == LinkKind::Invite {
        if s.is_empty() {
            return Err(err("missing_context_id"));
        }
        if !context_ok(s) {
            return Err(err("invalid_context_id"));
        }
    } else if !uuid_ok(s) {
        return Err(err("invalid_link"));
    }
    Ok(())
}
/// Freshness uses the caller's clock, never system time. ACKs have no timestamp.
pub fn check_freshness(sent_at: i64, now: i64, max_age: i64, future_skew: i64) -> Result<()> {
    if max_age < 0 || future_skew < 0 {
        return Err(err("invalid_freshness_policy"));
    }
    let age = i128::from(now) - i128::from(sent_at);
    if age > i128::from(max_age) {
        return Err(err("expired"));
    }
    if age < -i128::from(future_skew) {
        return Err(err("sent_in_future"));
    }
    Ok(())
}
/// Unauthenticated payload. Never treat this result as proof of identity or consent.
/// `/i/`: the decoded protocol-message JSON. `/connect*` (wire 0.2, `#j=`): the compact JWS
/// itself, as a JSON string.
#[derive(Debug)]
pub struct UntrustedLink {
    pub kind: LinkKind,
    pub segment: String,
    pub payload: Value,
}
impl UntrustedLink {
    /// The compact JWS of a connect link (`malformed_payload` for an `/i/` link).
    pub fn jws(&self) -> Result<&str> {
        match (&self.payload, self.kind) {
            (Value::String(jws), k) if k != LinkKind::Invite => Ok(jws),
            _ => Err(err("malformed_payload")),
        }
    }
}
fn compact_jws_shape(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}
/// Grammar/size/strict-JSON parsing only. Prefer `parse_verified_connect_link` for connect.
pub fn parse_untrusted_link(
    raw: &str,
    expected: LinkKind,
    policy: &LinkPolicy,
) -> Result<UntrustedLink> {
    // Scheme and host are case-sensitive, and surrounding whitespace is refused.
    // Reject before URL normalization: neither whitespace/control stripping nor
    // percent/dot-segment normalization may convert an invalid path into a valid one.
    if !raw.starts_with("https://") {
        return Err(err("wrong_scheme"));
    }
    if raw.len() > MAX_FRAGMENT_BYTES + 2048 {
        return Err(err("payload_too_large"));
    }
    if raw.chars().any(|c| c.is_ascii_control() || c == ' ') {
        return Err(err("invalid_link"));
    }
    let rest = &raw[8..];
    let slash = rest.find('/').ok_or_else(|| err("unsupported_path"))?;
    let authority = &rest[..slash];
    if !policy.hosts.iter().any(|h| h == authority) {
        return Err(err("wrong_host"));
    }
    let suffix = &rest[slash..];
    let (path, frag) = suffix
        .split_once('#')
        .map(|(a, b)| (a, Some(b)))
        .unwrap_or((suffix, None));
    let prefix = format!("/{}/", expected.prefix());
    let segment = path
        .strip_prefix(&prefix)
        .ok_or_else(|| err("unsupported_path"))?;
    // §14.3 step 5: a connect link over its cap is refused before anything is decoded.
    if expected != LinkKind::Invite && raw.len() > MAX_CONNECT_LINK_BYTES {
        return Err(err("link_too_long"));
    }
    segment_check(expected, segment)?;
    let fragment = frag
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("missing_fragment"))?;
    if expected != LinkKind::Invite {
        // Wire 0.2: a connect fragment is `j=` + the compact JWS verbatim. The 0.6 `p=`
        // grammar on a connect path is a Dayward 0.6 link: `legacy_protocol`, so the person
        // learns the other phone needs an update (TRANSPORT.md §14.2, §14.3 step 8).
        if fragment.starts_with("p=") {
            return Err(err("legacy_protocol"));
        }
        let jws = fragment
            .strip_prefix("j=")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err("invalid_fragment_payload"))?;
        if jws.len() > MAX_FRAGMENT_BYTES {
            return Err(err("payload_too_large"));
        }
        if !compact_jws_shape(jws) {
            return Err(err("invalid_fragment_payload"));
        }
        // The decoded-payload cap bounds the JWS payload segment once base64url-decoded.
        let segment_bytes = jws.split('.').nth(1).unwrap_or("").len() / 4 * 3;
        if segment_bytes > MAX_PAYLOAD_BYTES {
            return Err(err("payload_too_large"));
        }
        return Ok(UntrustedLink {
            kind: expected,
            segment: segment.into(),
            payload: Value::String(jws.into()),
        });
    }
    let encoded = fragment
        .strip_prefix("p=")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("invalid_fragment_payload"))?;
    if encoded.len() > MAX_FRAGMENT_BYTES {
        return Err(err("payload_too_large"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| err("invalid_fragment_payload"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        return Err(err("invalid_fragment_payload"));
    }
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(err("payload_too_large"));
    }
    let payload = crate::wire::parse_json(&bytes).map_err(|_| err("malformed_payload"))?;
    if !payload.is_object() {
        return Err(err("malformed_payload"));
    }
    Ok(UntrustedLink {
        kind: expected,
        segment: segment.into(),
        payload,
    })
}
/// Build a link. `/i/`: `payload` is the protocol message. `/connect*`: `payload` is the
/// leg's compact JWS as a JSON string; it is verified (proof of possession, wire fields,
/// path binding) and the link must fit in [`MAX_CONNECT_LINK_BYTES`] (`link_too_long`).
pub fn build_link(
    kind: LinkKind,
    segment: &str,
    payload: &Value,
    policy: &LinkPolicy,
) -> Result<String> {
    segment_check(kind, segment)?;
    if kind != LinkKind::Invite {
        let jws = payload.as_str().ok_or_else(|| err("malformed_payload"))?;
        return build_connect_link(kind, segment, jws, policy);
    }
    let message = crate::messages::normalize("protocol_message", payload)?;
    if message
        .pointer("/header/context_id")
        .and_then(Value::as_str)
        != Some(segment)
    {
        return Err(err("context_mismatch"));
    }
    let bytes = crate::wire::canonical_json(&message)?;
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(err("payload_too_large"));
    }
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    if encoded.len() > MAX_FRAGMENT_BYTES {
        return Err(err("payload_too_large"));
    }
    Ok(format!(
        "https://{}/{}/{}#p={}",
        policy.hosts[0],
        kind.prefix(),
        segment,
        encoded
    ))
}
fn connect_purpose(kind: LinkKind) -> Result<(crate::crypto::Purpose, &'static str)> {
    use crate::crypto::Purpose;
    Ok(match kind {
        LinkKind::ConnectRequest => (Purpose::ConnectRequest, "connect_request"),
        LinkKind::ConnectAccept => (Purpose::ConnectAccept, "connect_accept"),
        LinkKind::ConnectAck => (Purpose::ConnectAck, "connect_ack"),
        LinkKind::Invite => return Err(err("invalid_link_kind")),
    })
}
/// `https://<host>/<connect prefix>/<session_id>#j=<compact JWS>` (wire 0.2).
pub fn build_connect_link(
    kind: LinkKind,
    segment: &str,
    jws: &str,
    policy: &LinkPolicy,
) -> Result<String> {
    segment_check(kind, segment)?;
    let (purpose, wire_kind) = connect_purpose(kind)?;
    if !compact_jws_shape(jws) {
        return Err(err("malformed_payload"));
    }
    let signed = crate::crypto::verify_connect(purpose, jws)?;
    crate::messages::normalize(wire_kind, &signed)?;
    if signed.get("session_id").and_then(Value::as_str) != Some(segment) {
        return Err(err("session_mismatch"));
    }
    let link = format!(
        "https://{}/{}/{}#j={}",
        policy.hosts[0],
        kind.prefix(),
        segment,
        jws
    );
    if link.len() > MAX_CONNECT_LINK_BYTES {
        return Err(err("link_too_long"));
    }
    Ok(link)
}
/// The JWS layer's own refusal names (PROTOCOL.md §8.11); a connect LINK collapses them.
const JWS_LAYER_REASONS: [&str; 6] = [
    "wrong_part_count",
    "unexpected_padding",
    "malformed_base64",
    "invalid_header",
    "invalid_signature_length",
    "signature_verification_failed",
];
/// `verify` MUST verify pinned JWS purpose, signature, sender DID and wire field
/// validation, returning the authenticated payload. It must not merely decode it.
/// This injection seam supports independent crypto providers without weakening binding.
pub fn parse_verified_connect_link<F>(
    raw: &str,
    kind: LinkKind,
    policy: &LinkPolicy,
    now: i64,
    verify: F,
) -> Result<Value>
where
    F: FnOnce(LinkKind, &str) -> Result<Value>,
{
    if kind == LinkKind::Invite {
        return Err(err("invalid_link_kind"));
    }
    let link = parse_untrusted_link(raw, kind, policy)?;
    let jws = link.jws()?;
    // §14.3 step 11: every failure of the leg's JWS (shape, purpose header, signature, signer)
    // is `proof_of_possession_failed`; a payload that verifies but fails a field check keeps
    // that field's reason (`malformed_payload`, `invalid_display_name`, ...).
    let payload = verify(kind, jws).map_err(|e| {
        if JWS_LAYER_REASONS.contains(&e.0.as_str()) {
            err("proof_of_possession_failed")
        } else {
            e
        }
    })?;
    if payload.get("session_id").and_then(Value::as_str) != Some(&link.segment) {
        return Err(err("session_mismatch"));
    }
    if kind != LinkKind::ConnectAck {
        let sent = payload
            .get("sent_at")
            .and_then(Value::as_str)
            .ok_or_else(|| err("malformed_payload"))?;
        check_freshness(
            crate::wire::parse_timestamp(sent)?,
            now,
            policy.max_age_seconds,
            policy.future_skew_seconds,
        )?;
    }
    Ok(payload)
}
/// Invite links are always unsigned/unattributed. `validate` validates the protocol
/// message; returned data still requires recorded proposal binding and human consent.
pub fn parse_invite_link<F>(raw: &str, policy: &LinkPolicy, now: i64, validate: F) -> Result<Value>
where
    F: FnOnce(Value) -> Result<Value>,
{
    let link = parse_untrusted_link(raw, LinkKind::Invite, policy)?;
    let v = validate(link.payload)?;
    if v.pointer("/header/context_id").and_then(Value::as_str) != Some(&link.segment) {
        return Err(err("context_mismatch"));
    }
    let sent = v
        .pointer("/header/sent_at")
        .and_then(Value::as_str)
        .ok_or_else(|| err("malformed_payload"))?;
    check_freshness(
        crate::wire::parse_timestamp(sent)?,
        now,
        policy.max_age_seconds,
        policy.future_skew_seconds,
    )?;
    Ok(v)
}

/// Safe default: validates message fields, verifies connect proof of possession,
/// then enforces path binding and freshness. This does not replace stateful key
/// confirmation/activation or the application's affirmative human gate.
pub fn parse_link(raw: &str, kind: LinkKind, policy: &LinkPolicy, now: i64) -> Result<Value> {
    if kind == LinkKind::Invite {
        parse_invite_link(raw, policy, now, |v| {
            crate::messages::normalize("protocol_message", &v)
        })
    } else {
        parse_verified_connect_link(raw, kind, policy, now, |kind, jws| {
            let (purpose, wire_kind) = connect_purpose(kind)?;
            crate::messages::normalize(wire_kind, &crate::crypto::verify_connect(purpose, jws)?)
        })
    }
}

pub fn preflight_pair_id(s: &str) -> Result<()> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(err("bad_pair_id"))
    }
}
pub fn preflight_message_id(s: &str) -> Result<()> {
    if (1..=256).contains(&s.len()) {
        Ok(())
    } else {
        Err(err("bad_message_id"))
    }
}
pub fn preflight_body(s: &str) -> Result<()> {
    if s.len() <= MAX_BODY_BYTES {
        Ok(())
    } else {
        Err(err("body_too_large"))
    }
}
pub fn append_request(message_id: &str, body: &str) -> Result<Vec<u8>> {
    preflight_message_id(message_id)?;
    preflight_body(body)?;
    serde_json::to_vec(&json!({"messageId":message_id,"body":body}))
        .map_err(|_| err("malformed_payload"))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendResponse {
    pub seq: i64,
    pub duplicate: bool,
}
fn safe_integer(v: &Value, min: i64) -> Option<i64> {
    crate::wire::exact_integer(v)
        .ok()
        .and_then(|n| i64::try_from(n).ok())
        .filter(|n| *n >= min && *n <= MAX_SAFE_INTEGER)
}
pub fn parse_append_response(bytes: &[u8]) -> Result<AppendResponse> {
    if bytes.len() > 4096 {
        return Err(err("response_too_large"));
    }
    let v = crate::wire::parse_relay_json(bytes, 4096)?;
    Ok(AppendResponse {
        seq: safe_integer(&v["seq"], 1).ok_or_else(|| err("bad_cursor"))?,
        duplicate: v["duplicate"]
            .as_bool()
            .ok_or_else(|| err("malformed_payload"))?,
    })
}
/// One mailbox row. `body` is untrusted text: decode each row separately and skip a row
/// that does not decode.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub seq: Value,
    pub message_id: String,
    pub body: String,
    pub received_at: i64,
}
#[derive(Debug, Clone)]
pub struct RelayPage {
    pub messages: Vec<StoredMessage>,
    pub latest: Value,
}
/// Absolute ceiling on one relay list response, whatever page size was asked for.
/// A legitimate page is compact JWS text (no JSON escaping), so a full 500-row page
/// of maximum bodies is about 33 MB; without this ceiling a hostile relay could make
/// every poll buffer `limit * 6 * MAX_BODY_BYTES` (about 198 MB at 500).
/// `RelayClient::list` pages with a smaller limit when a response hits it.
pub const MAX_LIST_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// The page size `RelayClient::list_default` asks for.
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub fn list_response_limit(limit: usize) -> usize {
    (limit.clamp(1, 500) * (MAX_BODY_BYTES * 6 + 2048) + 4096).min(MAX_LIST_RESPONSE_BYTES)
}
pub fn parse_page(bytes: &[u8], limit: usize) -> Result<RelayPage> {
    let limit = limit.clamp(1, 500);
    if bytes.len() > list_response_limit(limit) {
        return Err(err("response_too_large"));
    }
    let v = crate::wire::parse_relay_json(bytes, list_response_limit(limit))?;
    let array = v
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| err("malformed_payload"))?;
    if array.len() > limit {
        return Err(err("response_too_large"));
    }
    let mut messages = Vec::new();
    for m in array {
        let body = m["body"].as_str().ok_or_else(|| err("malformed_payload"))?;
        let id = m["messageId"]
            .as_str()
            .ok_or_else(|| err("malformed_payload"))?;
        preflight_body(body)?;
        preflight_message_id(id)?;
        let received = crate::wire::exact_integer(&m["receivedAt"])
            .ok()
            .and_then(|n| i64::try_from(n).ok())
            .filter(|v| v.unsigned_abs() <= MAX_SAFE_INTEGER as u64)
            .ok_or_else(|| err("malformed_payload"))?;
        // Keep malformed numbering as data: cursor hold must not suppress real mail.
        messages.push(StoredMessage {
            seq: m.get("seq").cloned().unwrap_or(Value::Null),
            message_id: id.into(),
            body: body.into(),
            received_at: received,
        });
    }
    Ok(RelayPage {
        messages,
        latest: v.get("latest").cloned().unwrap_or(Value::Null),
    })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorAdvance {
    Advanced(i64),
    CaughtUp,
    Held,
}
pub fn next_cursor(page: &RelayPage, since: i64) -> CursorAdvance {
    if !(0..=MAX_SAFE_INTEGER).contains(&since) {
        return CursorAdvance::Held;
    }
    let latest = match safe_integer(&page.latest, 0) {
        Some(n) if n >= since => n,
        _ => return CursorAdvance::Held,
    };
    let mut max = since;
    for m in &page.messages {
        match safe_integer(&m.seq, 1) {
            Some(seq) if seq > since && seq <= latest && seq - since <= MAX_CURSOR_JUMP => {
                max = max.max(seq)
            }
            _ => return CursorAdvance::Held,
        }
    }
    if page.messages.is_empty() {
        CursorAdvance::CaughtUp
    } else {
        CursorAdvance::Advanced(max)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayFailure {
    pub code: String,
    pub status: u16,
    pub retry_after_seconds: Option<u64>,
}
impl std::fmt::Display for RelayFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (HTTP {})", self.code, self.status)
    }
}
impl std::error::Error for RelayFailure {}
pub fn retry_after_seconds(header: Option<&str>) -> u64 {
    match header
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(s) => match s.parse::<u64>() {
            Ok(0) => 60,
            Ok(n) => n.min(3600),
            Err(_) => 3600,
        },
        None => 60,
    }
}
/// Status/backoff are read before size checks. Malformed or oversized 429 bodies
/// preserve the rate-limit signal; server-authored message text is never surfaced.
pub fn classify_error(status: u16, body: Option<&[u8]>, retry_after: Option<&str>) -> RelayFailure {
    let retry = if status == 429 {
        Some(retry_after_seconds(retry_after))
    } else {
        None
    };
    let decoded = body
        .filter(|b| b.len() <= 4096)
        .and_then(|b| crate::wire::parse_relay_json(b, 4096).ok());
    let code = decoded
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(Value::as_str);
    let known = [
        "not_found",
        "method_not_allowed",
        "bad_request",
        "bad_message_id",
        "bad_cursor",
        "body_too_large",
        "mailbox_full",
        "rate_limited",
        "internal_error",
    ];
    let code = match code {
        Some(c) if known.contains(&c) => c,
        _ if status == 429 => "rate_limited",
        _ => "undecodable",
    };
    RelayFailure {
        code: code.into(),
        status,
        retry_after_seconds: if code == "rate_limited" {
            Some(retry.unwrap_or(60))
        } else {
            retry
        },
    }
}
#[derive(Clone)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}
impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &"[redacted capability]")
            .field("body_bytes", &self.body.len())
            .finish()
    }
}
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}
/// Adapter helper: preserves HTTP status/headers and buffers at most max+1
/// bytes, so oversize errors can still be classified as rate-limited. The HTTPS
/// adapter remains responsible for validating TLS and refusing redirects.
pub fn read_bounded_response<R: std::io::Read>(
    status: u16,
    headers: BTreeMap<String, String>,
    reader: R,
    max_body_bytes: usize,
) -> Result<HttpResponse> {
    read_bounded_response_until(status, headers, reader, max_body_bytes, None)
}
/// `read_bounded_response` with a wall-clock deadline across ALL body reads. A
/// per-read timeout alone lets a slow-drip server hold the read open indefinitely by
/// sending one byte just inside each timeout.
///
/// Guarantees, when `deadline` is set:
/// - no read starts at or after the deadline;
/// - the outcome is decided by the clock after EVERY read result (data, EOF or
///   error): if that read finished at or after the deadline, the body is a
///   `response_timeout`, even when the read completed it, so lateness never turns
///   into success depending on whether it showed up as data or as EOF;
/// - a 2xx response is returned only if every read finished before the deadline;
/// - for a non-2xx status a timeout or read failure keeps the status and headers
///   with an emptied body, so 429 / Retry-After survive.
///
/// This function cannot interrupt a read that is already blocked: one read that
/// starts just before the deadline can return as late as the reader's own
/// per-read timeout allows. A transport that needs a hard wall-clock bound must
/// also give its reader a total timeout ending at the deadline (`HttpsTransport`
/// does).
pub fn read_bounded_response_until<R: std::io::Read>(
    status: u16,
    headers: BTreeMap<String, String>,
    mut reader: R,
    max_body_bytes: usize,
    deadline: Option<std::time::Instant>,
) -> Result<HttpResponse> {
    let limit = max_body_bytes
        .checked_add(1)
        .ok_or_else(|| err("invalid_response_limit"))?;
    let past_deadline = || deadline.is_some_and(|d| std::time::Instant::now() >= d);
    let mut body = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let failure = loop {
        if past_deadline() {
            break Some("response_timeout");
        }
        let room = (limit - body.len()).min(chunk.len());
        if room == 0 {
            break None;
        }
        let result = reader.read(&mut chunk[..room]);
        // Decide by the clock first: a read that finished late is a timeout
        // whatever it returned.
        if past_deadline() {
            break Some("response_timeout");
        }
        match result {
            Ok(0) => break None,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break Some("response_read_failed"),
        }
    };
    if let Some(reason) = failure {
        if (200..300).contains(&status) {
            return Err(err(reason));
        }
        // An unreadable or stalled error body must not discard HTTP 429/backoff metadata.
        body.clear();
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}
/// Transport implementations MUST enforce max_body_bytes while streaming, never
/// follow redirects, validate TLS, and retain status/headers even if body is truncated.
/// Do not log request URLs: the mailbox ID is a bearer capability.
pub trait HttpTransport {
    fn execute(&mut self, request: HttpRequest, max_body_bytes: usize) -> Result<HttpResponse>;
}
#[derive(Debug)]
pub enum ClientError {
    Local(Error),
    Remote(RelayFailure),
}
impl From<Error> for ClientError {
    fn from(e: Error) -> Self {
        Self::Local(e)
    }
}
impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(e) => write!(f, "{e}"),
            Self::Remote(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for ClientError {}
/// The `pair_id` argument of `append` and `list` is the MAILBOX id (TRANSPORT.md 13.11). For an
/// active pair's long-term mailbox pass `crypto::mailbox_address`, never the bare pairId, which
/// anyone who saw both DIDs can compute; during one-scan pairing pass the one-scan mailbox id.
/// All of them share the 64-lowercase-hex shape `preflight_pair_id` enforces.
pub struct RelayClient<T> {
    origin: String,
    transport: T,
}
impl<T: HttpTransport> RelayClient<T> {
    pub fn new(origin: &str, transport: T, allow_loopback_http: bool) -> Result<Self> {
        let u = Url::parse(origin).map_err(|_| err("invalid_origin"))?;
        let loopback = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if (u.scheme() != "https" && !(u.scheme() == "http" && allow_loopback_http && loopback))
            || !u.username().is_empty()
            || u.password().is_some()
            || u.host_str().is_none()
            || !matches!(u.path(), "" | "/")
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err(err("invalid_origin"));
        }
        Ok(Self {
            origin: u.as_str().trim_end_matches('/').into(),
            transport,
        })
    }
    fn send(
        &mut self,
        request: HttpRequest,
        max: usize,
        allowed: &[u16],
    ) -> std::result::Result<HttpResponse, ClientError> {
        let response = self.transport.execute(request, max)?;
        if !allowed.contains(&response.status) {
            let retry = response
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                .map(|(_, v)| v.as_str());
            return Err(ClientError::Remote(classify_error(
                response.status,
                Some(&response.body),
                retry,
            )));
        }
        if response.body.len() > max {
            return Err(err("response_too_large").into());
        }
        Ok(response)
    }
    /// Caller must persist and reuse a CSPRNG-generated message ID across retries.
    pub fn append(
        &mut self,
        pair_id: &str,
        message_id: &str,
        body: &str,
    ) -> std::result::Result<AppendResponse, ClientError> {
        preflight_pair_id(pair_id)?;
        let body = append_request(message_id, body)?;
        let req = HttpRequest {
            method: "POST",
            url: format!("{}/pair/{pair_id}/messages", self.origin),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body,
        };
        let res = self.send(req, 4096, &[200, 201])?;
        Ok(parse_append_response(&res.body)?)
    }
    pub fn list(
        &mut self,
        pair_id: &str,
        since: i64,
        limit: usize,
    ) -> std::result::Result<RelayPage, ClientError> {
        preflight_pair_id(pair_id)?;
        if !(0..=MAX_SAFE_INTEGER).contains(&since) {
            return Err(err("bad_cursor").into());
        }
        let mut limit = limit.clamp(1, 500);
        loop {
            let req = HttpRequest {
                method: "GET",
                url: format!(
                    "{}/pair/{pair_id}/messages?since={since}&limit={limit}",
                    self.origin
                ),
                headers: BTreeMap::new(),
                body: Vec::new(),
            };
            match self.send(req, list_response_limit(limit), &[200]) {
                // Over the byte ceiling: ask again for fewer rows. The cursor only ever
                // advances over the rows actually returned, so a smaller page loses nothing.
                Err(ClientError::Local(e)) if e.0 == "response_too_large" && limit > 1 => {
                    limit /= 2;
                }
                result => return Ok(parse_page(&result?.body, limit)?),
            }
        }
    }
    /// `list` with `DEFAULT_PAGE_LIMIT` rows per page.
    pub fn list_default(
        &mut self,
        pair_id: &str,
        since: i64,
    ) -> std::result::Result<RelayPage, ClientError> {
        self.list(pair_id, since, DEFAULT_PAGE_LIMIT)
    }
    pub fn into_transport(self) -> T {
        self.transport
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_exact_integer_encodings() {
        for n in ["1", "1.0", "1e0", "1.000E+0", "10e-1"] {
            let append = format!(r#"{{"seq":{n},"duplicate":false}}"#);
            assert_eq!(
                parse_append_response(append.as_bytes()).unwrap().seq,
                1,
                "{n}"
            );
            let page = format!(
                r#"{{"latest":{n},"messages":[{{"seq":{n},"receivedAt":{n},"messageId":"m","body":"x"}}]}}"#
            );
            let p = parse_page(page.as_bytes(), 1).unwrap();
            assert_eq!(p.messages[0].received_at, 1);
            assert_eq!(next_cursor(&p, 0), CursorAdvance::Advanced(1), "{n}");
        }
        for n in [
            "1.1",
            "1.000000000000000000001",
            "9007199254740992",
            "1e100000",
            "18446744073709551616",
            "true",
            "\"1\"",
        ] {
            let append = format!(r#"{{"seq":{n},"duplicate":false}}"#);
            assert!(parse_append_response(append.as_bytes()).is_err(), "{n}");
            let page = format!(
                r#"{{"latest":{n},"messages":[{{"seq":{n},"receivedAt":0,"messageId":"m","body":"x"}}]}}"#
            );
            let p = parse_page(page.as_bytes(), 1).unwrap();
            assert_eq!(next_cursor(&p, 0), CursorAdvance::Held, "{n}");
            let time_page = format!(
                r#"{{"latest":1,"messages":[{{"seq":1,"receivedAt":{n},"messageId":"m","body":"x"}}]}}"#
            );
            assert!(parse_page(time_page.as_bytes(), 1).is_err(), "{n}");
        }
        for duplicate in ["1", "0", "null", "\"false\""] {
            assert!(parse_append_response(
                format!(r#"{{"seq":1,"duplicate":{duplicate}}}"#).as_bytes()
            )
            .is_err());
        }
    }
    #[test]
    fn cursor_adversarial_numbering_preserves_bodies() {
        for (seq, latest, since) in [
            (json!(1), json!(0), 0),
            (json!(1_000_001), json!(1_000_001), 0),
            (json!(MAX_SAFE_INTEGER + 1), json!(MAX_SAFE_INTEGER + 1), 0),
            (json!(-1), json!(1), 0),
            (json!(1.5), json!(2), 0),
            (json!("2"), json!(2), 0),
            (json!(1), json!(2), 1),
            (json!(2), json!(0), 1),
        ] {
            let bytes=serde_json::to_vec(&json!({"messages":[{"seq":seq,"messageId":"m","body":"authenticated later","receivedAt":1}],"latest":latest})).unwrap();
            let p = parse_page(&bytes, 1).unwrap();
            assert_eq!(next_cursor(&p, since), CursorAdvance::Held);
            assert_eq!(p.messages[0].body, "authenticated later");
        }
        let p = RelayPage {
            messages: vec![
                StoredMessage {
                    seq: json!(3),
                    message_id: "a".into(),
                    body: "a".into(),
                    received_at: 1,
                },
                StoredMessage {
                    seq: json!(1),
                    message_id: "b".into(),
                    body: "b".into(),
                    received_at: 1,
                },
            ],
            latest: json!(4),
        };
        assert_eq!(next_cursor(&p, 0), CursorAdvance::Advanced(3));
    }
    #[test]
    fn unpaired_surrogate_in_a_body_does_not_block_the_page() {
        let bytes = concat!(
            r#"{"latest":2,"messages":["#,
            r#"{"body":"\ud800","messageId":"m1","receivedAt":1,"seq":1},"#,
            r#"{"body":"b","messageId":"m2","receivedAt":1,"seq":2}]}"#
        );
        let page = parse_page(bytes.as_bytes(), 100).unwrap();
        assert_eq!(page.messages.len(), 2);
        assert_eq!(page.messages[1].body, "b");
        assert_eq!(next_cursor(&page, 0), CursorAdvance::Advanced(2));
        // The row itself is refused where it is decoded.
        assert!(crate::wire::parse_json(page.messages[0].body.as_bytes()).is_err());
        let append = br#"{"duplicate":false,"note":"\ud800","seq":1}"#;
        assert_eq!(parse_append_response(append).unwrap().seq, 1);
        let error = br#"{"error":"not_found","message":"\ud800"}"#;
        assert_eq!(classify_error(404, Some(error), None).code, "not_found");
    }
    #[test]
    fn recursive_duplicate_rejection_at_relay_and_link_boundaries() {
        for bytes in [
            br#"{"seq":1,"seq":2,"duplicate":true}"#.as_slice(),
            br#"{"seq":1,"duplicate":true,"extra":{"x":1,"\u0078":2}}"#,
        ] {
            assert!(parse_append_response(bytes).is_err());
        }
        assert!(parse_page(
            br#"{"latest":1,"messages":[],"\u006c atest":1,"extra":{"a":1,"a":2}}"#,
            1
        )
        .is_err());
        let p = LinkPolicy::new(&["links.partner.example.com"]).unwrap();
        let raw = format!(
            "https://links.partner.example.com/i/x#p={}",
            URL_SAFE_NO_PAD.encode(br#"{"jws":"x","nested":{"a":1,"\u0061":2}}"#)
        );
        assert!(parse_untrusted_link(&raw, LinkKind::Invite, &p).is_err());
    }
    #[test]
    fn link_strict_path_and_binding_and_clock() {
        let p = LinkPolicy::new(&["links.partner.example.com"]).unwrap();
        for path in ["i/../i/x", "i/%78", "i/x/", "i/x?foo=1"] {
            let u = format!("https://links.partner.example.com/{path}#p=e30");
            assert!(parse_untrusted_link(&u, LinkKind::Invite, &p).is_err());
        }
        for raw in [
            "https://links.partner.example.com:443/i/x#p=e30",
            "https://user@links.partner.example.com/i/x#p=e30",
            "https://links.partner.example.com.evil/i/x#p=e30",
            "https://links.partner.example.com/i/x#p=e30=",
        ] {
            assert!(parse_untrusted_link(raw, LinkKind::Invite, &p).is_err());
        }
        // PROTOCOL.md §8.11 names the two freshness refusals.
        assert_eq!(
            check_freshness(0, 259201, 259200, 300).unwrap_err().0,
            "expired"
        );
        assert_eq!(
            check_freshness(301, 0, 259200, 300).unwrap_err().0,
            "sent_in_future"
        );
        assert!(check_freshness(300, 0, 259200, 300).is_ok());
        assert!(check_freshness(i64::MIN, i64::MAX, 1, 1).is_err());
        // Wire 0.2: a `#p=` fragment on a connect path is a 0.6 link (TRANSPORT.md §14.2).
        let legacy = format!(
            "https://links.partner.example.com/connect/00000000-0000-0000-0000-000000000000#p={}",
            URL_SAFE_NO_PAD.encode(br#"{"jws":"signed"}"#)
        );
        assert_eq!(
            parse_untrusted_link(&legacy, LinkKind::ConnectRequest, &p)
                .unwrap_err()
                .0,
            "legacy_protocol"
        );
        // §14.3 step 5: a connect link over 1536 UTF-8 bytes is refused before any decode,
        // even when its JWS is garbage; exactly at the cap it reaches the later steps.
        let head =
            "https://links.partner.example.com/connect/00000000-0000-0000-0000-000000000000#j=";
        let at_cap = format!("{head}{}", "a".repeat(MAX_CONNECT_LINK_BYTES - head.len()));
        assert_eq!(at_cap.len(), MAX_CONNECT_LINK_BYTES);
        assert_eq!(
            parse_untrusted_link(&at_cap, LinkKind::ConnectRequest, &p)
                .unwrap_err()
                .0,
            "invalid_fragment_payload"
        );
        let over = format!("{at_cap}a");
        for kind in [
            LinkKind::ConnectRequest,
            LinkKind::ConnectAccept,
            LinkKind::ConnectAck,
        ] {
            let raw = over.replacen("/connect/", &format!("/{}/", kind.prefix()), 1);
            assert_eq!(
                parse_untrusted_link(&raw, kind, &p).unwrap_err().0,
                "link_too_long"
            );
        }
        let link = "https://links.partner.example.com/connect/00000000-0000-0000-0000-000000000000#j=eyJhIjoxfQ.eyJiIjoxfQ.c2ln";
        assert!(
            parse_verified_connect_link(link, LinkKind::ConnectRequest, &p, 0, |_, _| Err(err(
                "signature_invalid"
            )))
            .is_err()
        );
        // §14.3 step 11: JWS-layer failures collapse; a field's own reason passes through.
        for reason in JWS_LAYER_REASONS {
            assert_eq!(
                parse_verified_connect_link(link, LinkKind::ConnectRequest, &p, 0, |_, _| Err(
                    err(reason)
                ))
                .unwrap_err()
                .0,
                "proof_of_possession_failed"
            );
        }
        assert_eq!(
            parse_verified_connect_link(link, LinkKind::ConnectRequest, &p, 0, |_, _| Err(err(
                "invalid_display_name"
            )))
            .unwrap_err()
            .0,
            "invalid_display_name"
        );
        assert_eq!(
            parse_verified_connect_link(link, LinkKind::ConnectRequest, &p, 0, |_, _| Ok(
                json!({"session_id":"other"})
            ))
            .unwrap_err()
            .0,
            "session_mismatch"
        );
    }
    #[test]
    fn backoff_survives_oversize_and_ambiguous_status() {
        for value in [
            None,
            Some("0"),
            Some("-5"),
            Some("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some("garbage"),
        ] {
            assert_eq!(retry_after_seconds(value), 60);
        }
        assert_eq!(
            retry_after_seconds(Some("99999999999999999999999999")),
            3600
        );
        let f = classify_error(429, Some(&vec![b'x'; 5000]), Some("30"));
        assert_eq!(f.code, "rate_limited");
        assert_eq!(f.retry_after_seconds, Some(30));
        let f = classify_error(429, Some(br#"{"error":"not_found"}"#), Some("0"));
        assert_eq!(f.code, "not_found");
        assert_eq!(f.retry_after_seconds, Some(60));
        assert_eq!(
            classify_error(
                500,
                Some(br#"{"error":"not_found","error":"internal_error"}"#),
                None
            )
            .code,
            "undecodable"
        );
    }
    #[test]
    fn error_stream_failure_retains_status_and_backoff() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken"))
            }
        }
        let response = read_bounded_response(
            429,
            BTreeMap::from([("retry-after".into(), "25".into())]),
            Broken,
            4096,
        )
        .unwrap();
        let e = classify_error(
            response.status,
            Some(&response.body),
            response.headers.get("retry-after").map(String::as_str),
        );
        assert_eq!(e.retry_after_seconds, Some(25));
        assert!(read_bounded_response(200, BTreeMap::new(), Broken, 4096).is_err());
    }
    #[test]
    fn bounded_stream_and_receive_caps() {
        let response = read_bounded_response(
            429,
            BTreeMap::new(),
            std::io::Cursor::new(vec![b'x'; 100_000]),
            4096,
        )
        .unwrap();
        assert_eq!(response.body.len(), 4097);
        assert_eq!(
            classify_error(response.status, Some(&response.body), None).code,
            "rate_limited"
        );
        let huge=serde_json::to_vec(&json!({"latest":1,"messages":[{"seq":1,"messageId":"m","receivedAt":0,"body":"x".repeat(MAX_BODY_BYTES+1)}]})).unwrap();
        assert!(parse_page(&huge, 1).is_err());
        let two=serde_json::to_vec(&json!({"latest":2,"messages":[{"seq":1,"messageId":"m","receivedAt":0,"body":"x"},{"seq":2,"messageId":"n","receivedAt":0,"body":"y"}]})).unwrap();
        assert!(parse_page(&two, 1).is_err());
        let mock = Mock {
            responses: vec![],
            requests: vec![],
        };
        assert!(RelayClient::new("http://not-loopback.example", mock, true).is_err());
    }
    struct Mock {
        responses: Vec<HttpResponse>,
        requests: Vec<(HttpRequest, usize)>,
    }
    impl HttpTransport for Mock {
        fn execute(&mut self, r: HttpRequest, m: usize) -> Result<HttpResponse> {
            self.requests.push((r, m));
            Ok(self.responses.remove(0))
        }
    }
    /// Sends one byte per read, each well inside any per-read timeout.
    struct Drip(std::time::Duration);
    impl std::io::Read for Drip {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.0);
            buf[0] = b'x';
            Ok(1)
        }
    }
    #[test]
    fn slow_drip_body_is_cut_off_by_the_wall_clock_deadline() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let deadline = started + Duration::from_millis(200);
        let error = read_bounded_response_until(
            200,
            BTreeMap::new(),
            Drip(Duration::from_millis(10)),
            1 << 20,
            Some(deadline),
        )
        .unwrap_err();
        assert_eq!(error.0, "response_timeout");
        assert!(started.elapsed() < Duration::from_secs(2));
        // A stalled error body still keeps the status for backoff classification.
        let response = read_bounded_response_until(
            429,
            BTreeMap::from([("retry-after".into(), "9".into())]),
            Drip(Duration::from_millis(10)),
            1 << 20,
            Some(Instant::now() + Duration::from_millis(50)),
        )
        .unwrap();
        assert_eq!(response.status, 429);
        assert!(response.body.is_empty());
        // Without a deadline the size bound still ends the read at max + 1 bytes.
        let response =
            read_bounded_response(200, BTreeMap::new(), Drip(Duration::ZERO), 10).unwrap();
        assert_eq!(response.body.len(), 11);
    }
    /// Plays back a fixed list of reads, each after its own delay.
    enum Step {
        Data(&'static [u8]),
        Eof,
        Fail,
    }
    struct Script(std::collections::VecDeque<(std::time::Duration, Step)>);
    impl std::io::Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some((delay, step)) = self.0.pop_front() else {
                return Ok(0);
            };
            std::thread::sleep(delay);
            match step {
                Step::Data(bytes) => {
                    buf[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                Step::Eof => Ok(0),
                Step::Fail => Err(std::io::Error::other("reset")),
            }
        }
    }
    fn script(steps: Vec<(u64, Step)>) -> Script {
        Script(
            steps
                .into_iter()
                .map(|(ms, step)| (std::time::Duration::from_millis(ms), step))
                .collect(),
        )
    }
    // Every case below uses a 300 ms deadline and a 600 ms late read, so a loaded
    // machine can only make a read later, never turn a late read into an early one.
    #[test]
    fn eof_arriving_after_the_deadline_is_a_timeout_not_a_complete_body() {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_millis(300);
        let error = read_bounded_response_until(
            200,
            BTreeMap::new(),
            script(vec![(0, Step::Data(b"{\"seq\":1}")), (600, Step::Eof)]),
            4096,
            Some(deadline),
        )
        .unwrap_err();
        assert_eq!(error.0, "response_timeout");
    }
    #[test]
    fn data_returned_after_the_deadline_is_a_timeout_even_when_complete() {
        use std::time::{Duration, Instant};
        // The read starts before the deadline and returns the whole body after it.
        let deadline = Instant::now() + Duration::from_millis(300);
        let error = read_bounded_response_until(
            200,
            BTreeMap::new(),
            script(vec![(600, Step::Data(b"{\"seq\":1}")), (0, Step::Eof)]),
            4096,
            Some(deadline),
        )
        .unwrap_err();
        assert_eq!(error.0, "response_timeout");
    }
    #[test]
    fn read_failure_after_the_deadline_is_reported_as_a_timeout() {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_millis(300);
        let error = read_bounded_response_until(
            200,
            BTreeMap::new(),
            script(vec![(600, Step::Fail)]),
            4096,
            Some(deadline),
        )
        .unwrap_err();
        assert_eq!(error.0, "response_timeout");
    }
    #[test]
    fn eof_before_the_deadline_returns_the_full_body() {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(10);
        let response = read_bounded_response_until(
            201,
            BTreeMap::new(),
            script(vec![
                (0, Step::Data(b"{\"seq\":")),
                (0, Step::Data(b"1}")),
                (0, Step::Eof),
            ]),
            4096,
            Some(deadline),
        )
        .unwrap();
        assert_eq!(response.status, 201);
        assert_eq!(response.body, b"{\"seq\":1}");
    }
    #[test]
    fn late_eof_on_429_keeps_status_and_retry_after_with_an_emptied_body() {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_millis(300);
        let response = read_bounded_response_until(
            429,
            BTreeMap::from([("retry-after".into(), "31".into())]),
            script(vec![(0, Step::Data(b"{\"error\":")), (600, Step::Eof)]),
            4096,
            Some(deadline),
        )
        .unwrap();
        assert_eq!(response.status, 429);
        assert!(response.body.is_empty());
        let e = classify_error(
            response.status,
            Some(&response.body),
            response.headers.get("retry-after").map(String::as_str),
        );
        assert_eq!(e.code, "rate_limited");
        assert_eq!(e.retry_after_seconds, Some(31));
    }
    #[test]
    fn list_response_has_an_absolute_ceiling_and_pages_down_when_hit() {
        assert_eq!(list_response_limit(500), MAX_LIST_RESPONSE_BYTES);
        assert_eq!(list_response_limit(100), MAX_LIST_RESPONSE_BYTES);
        assert_eq!(list_response_limit(1), MAX_BODY_BYTES * 6 + 2048 + 4096);
        let oversized = |n: usize| HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: vec![b' '; n],
        };
        let mock = Mock {
            responses: vec![
                oversized(MAX_LIST_RESPONSE_BYTES + 1),
                HttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: br#"{"messages":[{"seq":1,"receivedAt":0,"messageId":"m","body":"x"}],"latest":1}"#.to_vec(),
                },
            ],
            requests: vec![],
        };
        let mut c = RelayClient::new("https://relay.example", mock, false).unwrap();
        let page = c.list(&"a".repeat(64), 0, 500).unwrap();
        assert_eq!(page.messages.len(), 1);
        let m = c.into_transport();
        assert!(m.requests[0].0.url.ends_with("since=0&limit=500"));
        assert_eq!(m.requests[0].1, MAX_LIST_RESPONSE_BYTES);
        assert!(m.requests[1].0.url.ends_with("since=0&limit=250"));
        // One row that is still over its bound is an error, never an endless retry.
        let one = list_response_limit(1);
        let mock = Mock {
            responses: vec![oversized(one + 1)],
            requests: vec![],
        };
        let mut c = RelayClient::new("https://relay.example", mock, false).unwrap();
        match c.list(&"a".repeat(64), 0, 1).unwrap_err() {
            ClientError::Local(e) => assert_eq!(e.0, "response_too_large"),
            other => panic!("unexpected {other}"),
        }
        assert_eq!(c.into_transport().requests.len(), 1);
        // The default page size is 100.
        let mock = Mock {
            responses: vec![HttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: br#"{"messages":[],"latest":0}"#.to_vec(),
            }],
            requests: vec![],
        };
        let mut c = RelayClient::new("https://relay.example", mock, false).unwrap();
        c.list_default(&"a".repeat(64), 0).unwrap();
        assert!(c.into_transport().requests[0]
            .0
            .url
            .ends_with("since=0&limit=100"));
    }
    #[test]
    fn client_mock_roundtrip_and_response_contract() {
        let mock = Mock {
            responses: vec![
                HttpResponse {
                    status: 201,
                    headers: BTreeMap::new(),
                    body: br#"{"seq":1,"duplicate":false}"#.to_vec(),
                },
                HttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: br#"{"messages":[],"latest":1}"#.to_vec(),
                },
            ],
            requests: vec![],
        };
        let mut c = RelayClient::new("https://relay.example", mock, false).unwrap();
        assert_eq!(
            c.append(&"a".repeat(64), "random-id-from-caller", "body")
                .unwrap()
                .seq,
            1
        );
        assert!(c.list(&"a".repeat(64), 0, 999).unwrap().messages.is_empty());
        let m = c.into_transport();
        assert!(m.requests[1].0.url.ends_with("since=0&limit=500"));
        assert_eq!(m.requests[0].1, 4096);
        let mock = Mock {
            responses: vec![HttpResponse {
                status: 429,
                headers: BTreeMap::from([("Retry-After".into(), "20".into())]),
                body: vec![b'x'; 5000],
            }],
            requests: vec![],
        };
        let mut c = RelayClient::new("https://relay.example", mock, false).unwrap();
        match c.append(&"a".repeat(64), "random-id", "x").unwrap_err() {
            ClientError::Remote(e) => assert_eq!(e.retry_after_seconds, Some(20)),
            _ => panic!("lost rate limit"),
        }
    }
}
