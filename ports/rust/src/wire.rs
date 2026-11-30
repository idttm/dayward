//! Bounded, duplicate-rejecting JSON and exact protocol canonical encoding.
use crate::{Error, Result};
use serde_json::{Map, Number, Value};
use std::str::FromStr;

pub const MAX_JSON_BYTES: usize = 1_048_576;
pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_JSON_NODES: usize = 65_536;
fn err(reason: &str) -> Error {
    Error(reason.into())
}

/// Parse hostile JSON before any typed materialization. Duplicate keys are compared
/// after escape decoding, without Unicode normalization, at every nesting level.
pub fn parse_json(bytes: &[u8]) -> Result<Value> {
    parse_json_bounded(bytes, MAX_JSON_BYTES)
}

/// A transport-specific byte budget; depth and node limits remain fixed.
pub fn parse_json_bounded(bytes: &[u8], max_bytes: usize) -> Result<Value> {
    parse(bytes, max_bytes, false)
}

/// `parse_json_bounded` for relay responses only: an unpaired surrogate escape in a
/// string value reads as U+FFFD instead of refusing the document. Anyone who can write
/// to a mailbox can store a body holding one, and refusing the page would let that one
/// row block every other row. The body is refused when it is itself decoded.
pub(crate) fn parse_relay_json(bytes: &[u8], max_bytes: usize) -> Result<Value> {
    parse(bytes, max_bytes, true)
}
fn parse(bytes: &[u8], max_bytes: usize, replace_unpaired: bool) -> Result<Value> {
    if bytes.len() > max_bytes {
        return Err(err("json_too_large"));
    }
    std::str::from_utf8(bytes).map_err(|_| err("invalid_json"))?;
    let mut p = Parser {
        bytes,
        at: 0,
        nodes: 0,
        replace_unpaired,
    };
    let value = p.value(0)?;
    p.ws();
    if p.at != bytes.len() {
        return Err(err("invalid_json"));
    }
    Ok(value)
}
struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    nodes: usize,
    replace_unpaired: bool,
}
/// Rewrites each unpaired surrogate escape of one JSON string token to `\ufffd`.
fn replace_unpaired_escapes(token: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(token.len());
    let mut at = 0;
    while at < token.len() {
        let keep = match (escaped_unit(token, at), escaped_unit(token, at + 6)) {
            (Some(0xd800..=0xdbff), Some(0xdc00..=0xdfff)) => 12,
            (Some(0xd800..=0xdfff), _) => {
                out.extend_from_slice(b"\\ufffd");
                at += 6;
                continue;
            }
            // A backslash and the byte it escapes stay together.
            _ if token[at] == b'\\' => 2,
            _ => 1,
        };
        let end = (at + keep).min(token.len());
        out.extend_from_slice(&token[at..end]);
        at = end;
    }
    out
}
/// The UTF-16 code unit of the `\uXXXX` escape at `at`, if there is one.
fn escaped_unit(token: &[u8], at: usize) -> Option<u16> {
    let hex = token.get(at..at + 6)?.strip_prefix(b"\\u")?;
    if !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
}
impl Parser<'_> {
    fn ws(&mut self) {
        while self.at < self.bytes.len()
            && matches!(self.bytes[self.at], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.at += 1;
        }
    }
    fn take(&mut self, c: u8) -> bool {
        if self.bytes.get(self.at) == Some(&c) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn string(&mut self) -> Result<String> {
        let token = self.string_token()?;
        serde_json::from_slice(token).map_err(|_| err("invalid_json"))
    }
    /// Moves past one string and returns its bytes, quotes included.
    fn string_token(&mut self) -> Result<&[u8]> {
        let start = self.at;
        if !self.take(b'"') {
            return Err(err("invalid_json"));
        }
        while let Some(&b) = self.bytes.get(self.at) {
            self.at += 1;
            if b == b'"' {
                return Ok(&self.bytes[start..self.at]);
            }
            if b == b'\\' {
                if self.at >= self.bytes.len() {
                    return Err(err("invalid_json"));
                }
                self.at += 1;
            } else if b < 0x20 {
                return Err(err("invalid_json"));
            }
        }
        Err(err("invalid_json"))
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_JSON_DEPTH || self.nodes >= MAX_JSON_NODES {
            return Err(err("json_complexity_limit"));
        }
        self.nodes += 1;
        self.ws();
        match self.bytes.get(self.at).copied() {
            Some(b'"') if self.replace_unpaired => {
                let token = replace_unpaired_escapes(self.string_token()?);
                serde_json::from_slice(&token).map_err(|_| err("invalid_json"))
            }
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'{') => {
                self.at += 1;
                self.ws();
                let mut map = Map::new();
                if self.take(b'}') {
                    return Ok(Value::Object(map));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    if map.contains_key(&key) {
                        return Err(err("duplicate_json_key"));
                    }
                    self.ws();
                    if !self.take(b':') {
                        return Err(err("invalid_json"));
                    }
                    let val = self.value(depth + 1)?;
                    map.insert(key, val);
                    self.ws();
                    if self.take(b'}') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err(err("invalid_json"));
                    }
                }
                Ok(Value::Object(map))
            }
            Some(b'[') => {
                self.at += 1;
                self.ws();
                let mut list = Vec::new();
                if self.take(b']') {
                    return Ok(Value::Array(list));
                }
                loop {
                    list.push(self.value(depth + 1)?);
                    self.ws();
                    if self.take(b']') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err(err("invalid_json"));
                    }
                }
                Ok(Value::Array(list))
            }
            Some(b't' | b'f' | b'n') => {
                for (word, v) in [
                    (b"true".as_slice(), Value::Bool(true)),
                    (b"false".as_slice(), Value::Bool(false)),
                    (b"null".as_slice(), Value::Null),
                ] {
                    if self.bytes[self.at..].starts_with(word) {
                        self.at += word.len();
                        return Ok(v);
                    }
                }
                Err(err("invalid_json"))
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.at;
                while self
                    .bytes
                    .get(self.at)
                    .is_some_and(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    self.at += 1;
                }
                let raw = std::str::from_utf8(&self.bytes[start..self.at])
                    .map_err(|_| err("invalid_json"))?;
                // Number::from_str enforces JSON syntax without floating-point conversion.
                Number::from_str(raw)
                    .map(Value::Number)
                    .map_err(|_| err("invalid_json"))
            }
            _ => Err(err("invalid_json")),
        }
    }
}

/// Interpret an integer token exactly, including exponent/fraction spellings. No f64 rounding.
pub fn exact_integer(value: &Value) -> Result<i128> {
    let n = value
        .as_number()
        .ok_or_else(|| err("invalid_integer"))?
        .to_string();
    let (negative, n) = match n.strip_prefix('-') {
        Some(s) => (true, s),
        None => (false, n.as_str()),
    };
    let mut pieces = n.split(['e', 'E']);
    let mantissa = pieces.next().unwrap_or("");
    let exponent_text = pieces.next();
    let frac = mantissa.split_once('.').map_or(0, |(_, b)| b.len());
    let mut digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    if digits.bytes().all(|b| b == b'0') {
        return Ok(0);
    }
    let exponent: i64 = match exponent_text {
        Some(s) => s.parse().map_err(|_| err("invalid_integer"))?,
        None => 0,
    };
    let shift = exponent
        .checked_sub(frac as i64)
        .ok_or_else(|| err("invalid_integer"))?;
    if shift < 0 {
        let remove = shift.unsigned_abs();
        if remove > digits.len() as u64 {
            return Err(err("invalid_integer"));
        }
        let keep = digits.len() - remove as usize;
        if !digits[keep..].bytes().all(|b| b == b'0') {
            return Err(err("invalid_integer"));
        }
        digits.truncate(keep);
    } else {
        if shift > 38 {
            return Err(err("invalid_integer"));
        }
        digits.extend(std::iter::repeat_n('0', shift as usize));
    }
    let trimmed = digits.trim_start_matches('0');
    if trimmed.len() > 38 {
        return Err(err("invalid_integer"));
    }
    let magnitude: i128 = trimmed.parse().map_err(|_| err("invalid_integer"))?;
    Ok(if negative { -magnitude } else { magnitude })
}

/// Encode an already validated wire value. Nulls are forbidden: models must omit optionals.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>> {
    fn encode(v: &Value, out: &mut String, depth: usize) -> Result<()> {
        if depth > MAX_JSON_DEPTH {
            return Err(err("json_complexity_limit"));
        }
        match v {
            Value::Null => return Err(err("null_not_canonical")),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(_) => out.push_str(&exact_integer(v)?.to_string()),
            Value::String(s) => out.push_str(
                &serde_json::to_string(s)
                    .map_err(|_| err("invalid_json"))?
                    .replace('/', "\\/"),
            ),
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    encode(x, out, depth + 1)?;
                }
                out.push(']');
            }
            Value::Object(m) => {
                out.push('{');
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort_unstable();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    encode(&Value::String((*k).clone()), out, depth + 1)?;
                    out.push(':');
                    encode(&m[*k], out, depth + 1)?;
                }
                out.push('}');
            }
        }
        if out.len() > MAX_JSON_BYTES {
            return Err(err("json_too_large"));
        }
        Ok(())
    }
    let mut out = String::new();
    encode(value, &mut out, 0)?;
    Ok(out.into_bytes())
}

/// Earliest and latest instants the protocol can carry (PROTOCOL.md §6.1 rule 7):
/// 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z.
pub const MIN_TIMESTAMP_SECONDS: i64 = -62_135_596_800;
pub const MAX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The ONE receive grammar for every timestamp on the wire (PROTOCOL.md §6.1 rule 7):
/// `YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)`, ASCII digits only, fully anchored,
/// uppercase `T` and `Z`, year 0001-9999, a day that exists in its month, hour 00-23,
/// minute 00-59, second 00-59 (no leap second), offset 00-23:00-59, the instant after
/// the offset inside 0001-01-01T00:00:00Z..9999-12-31T23:59:59Z, the fraction floored
/// (rule 6). Returns whole Unix seconds. Every parsing site in this crate calls this.
pub fn parse_timestamp(s: &str) -> Result<i64> {
    let bad = || err("invalid_timestamp");
    let b = s.as_bytes();
    let digits = |from: usize, len: usize| -> Result<i64> {
        let part = b.get(from..from + len).ok_or_else(bad)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        Ok(part.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0')))
    };
    let at = |i: usize, c: u8| -> Result<()> {
        if b.get(i) == Some(&c) {
            Ok(())
        } else {
            Err(bad())
        }
    };
    let year = digits(0, 4)?;
    at(4, b'-')?;
    let month = digits(5, 2)?;
    at(7, b'-')?;
    let day = digits(8, 2)?;
    at(10, b'T')?;
    let hour = digits(11, 2)?;
    at(13, b':')?;
    let minute = digits(14, 2)?;
    at(16, b':')?;
    let second = digits(17, 2)?;
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start || i - start > 9 {
            return Err(bad());
        }
    }
    let offset = match b.get(i) {
        Some(b'Z') if b.len() == i + 1 => 0,
        Some(&sign @ (b'+' | b'-')) if b.len() == i + 6 => {
            let oh = digits(i + 1, 2)?;
            at(i + 3, b':')?;
            let om = digits(i + 4, 2)?;
            if oh > 23 || om > 59 {
                return Err(bad());
            }
            let total = oh * 3600 + om * 60;
            if sign == b'+' {
                total
            } else {
                -total
            }
        }
        _ => return Err(bad()),
    };
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    let local = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    let instant = local - offset;
    if !(MIN_TIMESTAMP_SECONDS..=MAX_TIMESTAMP_SECONDS).contains(&instant) {
        return Err(bad());
    }
    Ok(instant)
}
/// The canonical writer form (rule 5): `YYYY-MM-DDTHH:MM:SSZ`, UTC, no fraction.
pub fn format_timestamp(seconds: i64) -> Result<String> {
    if !(MIN_TIMESTAMP_SECONDS..=MAX_TIMESTAMP_SECONDS).contains(&seconds) {
        return Err(err("invalid_timestamp"));
    }
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let rest = seconds.rem_euclid(86_400);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    ))
}
pub fn normalize_timestamp(s: &str) -> Result<String> {
    format_timestamp(parse_timestamp(s)?)
}
pub fn is_trim(c: char) -> bool {
    matches!(c,'\u{9}'..='\u{d}'|' '| '\u{85}'|'\u{a0}'|'\u{1680}'|'\u{2000}'..='\u{200b}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}')
}
pub fn has_disallowed_control(s: &str) -> bool {
    s.chars().any(|c| matches!(c,'\u{0}'..='\u{1f}'|'\u{7f}'|'\u{61c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
pub fn validate_text(s: &str, max: usize, nonempty: bool) -> Result<()> {
    if (nonempty && s.trim_matches(is_trim).is_empty())
        || has_disallowed_control(s)
        || s.chars().count() > max
    {
        return Err(err("invalid_text"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicates_at_every_depth() {
        for b in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"v":[{"a":1,"a":2}]}"#,
        ] {
            assert_eq!(
                parse_json(b.as_bytes()).unwrap_err().0,
                "duplicate_json_key"
            );
        }
        assert!(parse_json("{\"é\":1,\"é\":2}".as_bytes()).is_ok());
    }
    #[test]
    fn rejects_invalid_json() {
        for x in [
            "01",
            "+1",
            "1.",
            "[1,]",
            "{\"a\":1,}",
            "true false",
            "\"\\ud800\"",
            "NaN",
            "1e",
        ] {
            assert!(parse_json(x.as_bytes()).is_err(), "{x}");
        }
    }
    #[test]
    fn relay_strings_replace_only_unpaired_surrogates() {
        for (input, want) in [
            (r#""\ud800""#, "\u{fffd}"),
            (r#""\udc00x""#, "\u{fffd}x"),
            (r#""\ud800\ud800\udc00""#, "\u{fffd}\u{10000}"),
            (r#""\uD83D\uDE00""#, "\u{1f600}"),
            (r#""\ud800\n""#, "\u{fffd}\n"),
            (r#""\\ud800""#, "\\ud800"),
            (r#""\\\ud800""#, "\\\u{fffd}"),
        ] {
            let value = parse_relay_json(input.as_bytes(), MAX_JSON_BYTES).unwrap();
            assert_eq!(value, want, "{input}");
        }
        for bad in [
            r#""\ud80""#,
            r#""\x""#,
            r#""\ud800"#,
            r#""\"#,
            r#"{"\ud800":1}"#,
            r#"{"a":1,"\u0061":"\ud800"}"#,
        ] {
            assert!(
                parse_relay_json(bad.as_bytes(), MAX_JSON_BYTES).is_err(),
                "{bad}"
            );
        }
        assert!(parse_json(br#""\ud800""#).is_err());
    }
    #[test]
    fn bounds_before_decode() {
        assert!(parse_json(&vec![b' '; MAX_JSON_BYTES + 1]).is_err());
        assert!(parse_json(format!("{}0{}", "[".repeat(66), "]".repeat(66)).as_bytes()).is_err());
    }
    #[test]
    fn exact_numbers() {
        for s in ["1", "1.0", "1e0", "1E0", "10e-1"] {
            assert_eq!(
                exact_integer(&parse_json(s.as_bytes()).unwrap()).unwrap(),
                1
            );
        }
        assert!(
            exact_integer(&parse_json(b"1.0000000000000000000000000000000000001").unwrap())
                .is_err()
        );
        assert_eq!(
            exact_integer(&parse_json(b"9007199254740993").unwrap()).unwrap(),
            9007199254740993
        );
    }
    #[test]
    fn canonical_bytes() {
        assert_eq!(
            canonical_json(&parse_json("{\"z\":\"Київ/😀\",\"a\":1.0}".as_bytes()).unwrap())
                .unwrap(),
            "{\"a\":1,\"z\":\"Київ\\/😀\"}".as_bytes()
        );
    }
    #[test]
    fn dates() {
        assert_eq!(
            normalize_timestamp("2026-08-02T14:34:56.999+02:00").unwrap(),
            "2026-08-02T12:34:56Z"
        );
        for s in [
            "2026-02-31T12:00:00Z",
            "2027-02-29T12:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01 00:00:00Z",
        ] {
            assert!(normalize_timestamp(s).is_err());
        }
    }
}
