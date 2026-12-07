//! Go's decoding of a JSON value into a struct, as the Go reference reads
//! statements, a subject bundle's extension and projection, an index root's
//! statement and a bundle's disclosed headers: the parts whose behaviour a
//! reader in another language must match to accept and refuse the same
//! input.
//!
//! Go's `decodeStrict` and `strictDecode` are `encoding/json/v2` with unknown
//! members rejected (evidencebook#1072):
//!
//! - A member names a field exactly; any other member, a member in another
//!   case included, is an error, and so is a name repeated in one object at
//!   any depth of the text ([`strict_text`]).
//! - `null` zeroes its field: a string is "", a number 0, a struct its zero
//!   value, and a slice, map or pointer nil (`None` here).
//! - A string field takes a string; an integer field a number written as an
//!   integer in its range, with no fraction or exponent; a boolean field a
//!   boolean; a time an RFC 3339 string; a byte slice padded standard base64.
//!   Text that is not valid UTF-8, or a lone surrogate escape, is an error.
//!
//! Go's plain `json.Unmarshal` (v1), which reads a bundle's probe, matches a
//! name in another case too and ignores unknown members ([`fields`] with
//! `strict` false), and its `decodeJSON` replaces invalid UTF-8 and lone
//! surrogates ([`v1_text`]).

use serde_json::{Map, Value};

/// SHA-256 of each member `record-header.schema.json` lists for a header's
/// correlation; the digests of the schema's three names, in its order. `evidencebook_deal::v1::exact`'s tests
/// hold them to the schema.
pub const CORRELATION_NAMES: [[u8; 32]; 3] = [
    hex_digest(*b"78fa58ebf33f1392b50ce2fbe95a73a7588a0beaf4a007559517addc8912b355"),
    hex_digest(*b"50d465f4b00c1260e0b44e9449fc8e3fc9105959fa0c783c915c052af18e00ec"),
    hex_digest(*b"cf86218a8f3fc33a72b58976e2229b783f8a2ad4db1f33582347f88e587ff32b"),
];

const fn hex_digest(h: [u8; 64]) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            _ => c - b'a' + 10,
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(h[2 * i]) << 4 | nib(h[2 * i + 1]);
        i += 1;
    }
    out
}

/// Go's `encoding/json` name match against an ASCII field name: ASCII case,
/// U+017F as `s` and U+212A as `k` (the only non-ASCII runes whose simple
/// case folding reaches an ASCII letter).
pub(crate) fn name_matches(key: &str, field: &str) -> bool {
    let fold = |c: char| match c {
        '\u{017F}' => 's',
        '\u{212A}' => 'k',
        c => c.to_ascii_lowercase(),
    };
    key.chars().count() == field.chars().count()
        && key
            .chars()
            .zip(field.chars())
            .all(|(a, b)| fold(a) == fold(b))
}

/// The members of `object`, in order, each with the index of the field of
/// `fields` it names. `strict` is v2's `decodeStrict`: an exact name only,
/// and any other member an error. Otherwise it is v1's `json.Unmarshal`: an
/// exact name first, then one in another case (Go's folding), and any other
/// member skipped.
pub(crate) fn fields<'a>(
    object: &'a Map<String, Value>,
    names: &[&str],
    strict: bool,
    what: &str,
) -> Result<Vec<(usize, &'a Value)>, String> {
    let mut out = Vec::new();
    for (key, value) in object {
        let exact = names.iter().position(|n| n == key);
        let at = if strict {
            exact
        } else {
            exact.or_else(|| names.iter().position(|n| name_matches(key, n)))
        };
        match at {
            Some(at) => out.push((at, value)),
            None if strict => return Err(format!("{what}: unknown object member name {key:?}")),
            None => {}
        }
    }
    Ok(out)
}

/// JSON text as v2's `decodeStrict` reads it: valid UTF-8 with no lone
/// surrogate escape (serde_json refuses both), and no object naming a member
/// twice, at any depth.
pub(crate) fn strict_text(data: &[u8]) -> Result<Value, String> {
    use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
    struct NoRepeats;
    impl<'de> Deserialize<'de> for NoRepeats {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = NoRepeats;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("JSON")
                }
                fn visit_bool<E>(self, _: bool) -> Result<NoRepeats, E> {
                    Ok(NoRepeats)
                }
                fn visit_i64<E>(self, _: i64) -> Result<NoRepeats, E> {
                    Ok(NoRepeats)
                }
                fn visit_u64<E>(self, _: u64) -> Result<NoRepeats, E> {
                    Ok(NoRepeats)
                }
                fn visit_f64<E>(self, _: f64) -> Result<NoRepeats, E> {
                    Ok(NoRepeats)
                }
                fn visit_str<E>(self, _: &str) -> Result<NoRepeats, E> {
                    Ok(NoRepeats)
                }
                fn visit_unit<E>(self) -> Result<NoRepeats, E> {
                    Ok(NoRepeats)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoRepeats, A::Error> {
                    while seq.next_element::<NoRepeats>()?.is_some() {}
                    Ok(NoRepeats)
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoRepeats, A::Error> {
                    let mut seen = std::collections::BTreeSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !seen.insert(key.clone()) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate object member name {key:?}"
                            )));
                        }
                        map.next_value::<NoRepeats>()?;
                    }
                    Ok(NoRepeats)
                }
            }
            d.deserialize_any(V)
        }
    }
    serde_json::from_slice::<NoRepeats>(data).map_err(|e| e.to_string())?;
    serde_json::from_slice(data).map_err(|e| e.to_string())
}

/// A struct's JSON: an object, or `null` (`None`: the struct is left as it
/// is).
pub(crate) fn object<'a>(
    v: &'a Value,
    what: &str,
) -> Result<Option<&'a Map<String, Value>>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Object(o) => Ok(Some(o)),
        _ => Err(format!("{what}: not a JSON object")),
    }
}

/// A string field.
pub(crate) fn string(v: &Value, into: &mut String, what: &str) -> Result<(), String> {
    match v {
        Value::Null => Ok(()),
        Value::String(s) => {
            *into = s.clone();
            Ok(())
        }
        _ => Err(format!("{what}: not a string")),
    }
}

/// A boolean field.
pub(crate) fn boolean(v: &Value, into: &mut bool, what: &str) -> Result<(), String> {
    match v {
        Value::Null => Ok(()),
        Value::Bool(b) => {
            *into = *b;
            Ok(())
        }
        _ => Err(format!("{what}: not a boolean")),
    }
}

/// The text of a JSON number written as an integer (an optional `-` and
/// digits), or `None`.
fn integer_text(v: &Value) -> Option<String> {
    let Value::Number(n) = v else { return None };
    let text = n.to_string();
    let digits = text.strip_prefix('-').unwrap_or(&text);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(text)
}

/// A `uint64` field.
pub(crate) fn uint(v: &Value, into: &mut u64, what: &str) -> Result<(), String> {
    if v.is_null() {
        return Ok(());
    }
    match integer_text(v).and_then(|t| t.parse::<u64>().ok()) {
        Some(n) => {
            *into = n;
            Ok(())
        }
        None => Err(format!("{what}: not a uint64")),
    }
}

/// An `int` (64-bit) field.
pub(crate) fn int(v: &Value, into: &mut i64, what: &str) -> Result<(), String> {
    if v.is_null() {
        return Ok(());
    }
    match integer_text(v).and_then(|t| t.parse::<i64>().ok()) {
        Some(n) => {
            *into = n;
            Ok(())
        }
        None => Err(format!("{what}: not an int")),
    }
}

/// A `[]string` field: `null` is nil; a `null` element is "".
pub(crate) fn strings(v: &Value, into: &mut Option<Vec<String>>, what: &str) -> Result<(), String> {
    match v {
        Value::Null => {
            *into = None;
            Ok(())
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let mut s = String::new();
                string(item, &mut s, what)?;
                out.push(s);
            }
            *into = Some(out);
            Ok(())
        }
        _ => Err(format!("{what}: not an array")),
    }
}

/// A `time.Time` field under v2: `null` is the zero time; otherwise a string
/// in strict RFC 3339 ([`rfc3339`]).
pub(crate) fn time(v: &Value, into: &mut String, what: &str) -> Result<(), String> {
    match v {
        Value::Null => Ok(()),
        Value::String(s) if rfc3339(s) => {
            *into = s.clone();
            Ok(())
        }
        _ => Err(format!("{what}: not an RFC 3339 time")),
    }
}

/// Go's strict RFC 3339 (`time.RFC3339Nano` as v2 reads a `time.Time`):
/// `YYYY-MM-DDTHH:MM:SS`, an optional fraction of seconds (`.` and digits),
/// then `Z` or `+HH:MM` / `-HH:MM`, each field in range (a day valid for its
/// month, hour under 24, offset hour under 24 and minute under 60).
pub(crate) fn rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |at: usize, n: usize| -> Option<u32> {
        let part = b.get(at..at + n)?;
        part.iter().all(u8::is_ascii_digit).then(|| {
            part.iter()
                .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'))
        })
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        digits(0, 4),
        digits(5, 2),
        digits(8, 2),
        digits(11, 2),
        digits(14, 2),
        digits(17, 2),
    ) else {
        return false;
    };
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if day < 1 || day > days || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let mut at = 19;
    if b.get(at) == Some(&b'.') {
        let start = at + 1;
        at = start;
        while b.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        if at == start {
            return false;
        }
    }
    match b.get(at) {
        Some(b'Z') => at + 1 == b.len(),
        Some(b'+' | b'-') => {
            let (Some(oh), Some(om)) = (digits(at + 1, 2), digits(at + 4, 2)) else {
                return false;
            };
            b.get(at + 3) == Some(&b':') && at + 6 == b.len() && oh < 24 && om < 60
        }
        _ => false,
    }
}

/// The one syntax of a placement member's times in every implementation: an
/// upper case `T`, an upper case `Z` or a numeric offset, a `.` fraction, and no
/// leap second.
pub(crate) fn strict_time(s: &str) -> bool {
    rfc3339(s) && !s.contains(',') && s.get(17..19) != Some("60")
}

/// The instant of a time [`rfc3339`] accepts, as seconds since the Unix epoch
/// and nanoseconds (fraction digits past nine are dropped), offset applied.
pub(crate) fn rfc3339_instant(s: &str) -> Option<(i64, u32)> {
    if !rfc3339(s) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> i64 { s[r].parse().unwrap_or(0) };
    let (y, mo, d) = (n(0..4), n(5..7), n(8..10));
    let (h, mi, sec) = (n(11..13), n(14..16), n(17..19));
    // Days from civil (proleptic Gregorian), 1970-01-01 = 0.
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut at = 19;
    let mut nanos = 0u32;
    if s.as_bytes().get(at) == Some(&b'.') {
        let digits: String = s[at + 1..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        at += 1 + digits.len();
        let mut padded = digits.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        nanos = padded.parse().unwrap_or(0);
    }
    let offset = match s.as_bytes().get(at) {
        Some(b'+') => n(at + 1..at + 3) * 3600 + n(at + 4..at + 6) * 60,
        Some(b'-') => -(n(at + 1..at + 3) * 3600 + n(at + 4..at + 6) * 60),
        _ => 0,
    };
    Some((days * 86_400 + h * 3600 + mi * 60 + sec - offset, nanos))
}

/// A `[]byte` field under v2: `null` is nil; otherwise a string in padded
/// standard base64 (an array is an error).
pub(crate) fn bytes(v: &Value, into: &mut Option<Vec<u8>>, what: &str) -> Result<(), String> {
    match v {
        Value::Null => {
            *into = None;
            Ok(())
        }
        Value::String(s) => match std_base64(s) {
            Some(out) => {
                *into = Some(out);
                Ok(())
            }
            None => Err(format!("{what}: not base64")),
        },
        _ => Err(format!("{what}: not a string")),
    }
}

/// Padded standard base64 as v2 decodes a byte slice: the standard alphabet
/// and padding only, nothing skipped.
fn std_base64(s: &str) -> Option<Vec<u8>> {
    let text: Vec<u8> = s.bytes().collect();
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let quanta = text.len() / 4;
    for (i, q) in text.chunks(4).enumerate() {
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != quanta) {
            return None;
        }
        let mut n = 0u32;
        for &c in &q[..4 - pad] {
            n = n << 6 | value(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn times_as_go_parses_them() {
        for good in ["2026-11-27T00:00:00Z", "2024-02-29T23:59:59.123+05:30"] {
            assert!(rfc3339(good), "{good}");
        }
        for bad in [
            "2026-01-01T00:00:00,5Z",
            "2026-01-01T0:00:00Z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00+00:60",
            "",
            "x",
            "2026-11-27",
            "2026-02-29T00:00:00Z",
            "2026-11-27T24:00:00Z",
            "2026-11-27T00:00:00",
            "2026-11-27T00:00:00.Z",
            "2026-11-27T00:00:00+0530",
            "2026-11-27t00:00:00Z",
            "2026-13-01T00:00:00Z",
        ] {
            assert!(!rfc3339(bad), "{bad}");
        }
    }

    #[test]
    fn base64_as_go_decodes_it() {
        assert_eq!(std_base64("aGk="), Some(b"hi".to_vec()));
        assert_eq!(std_base64("aG\nk="), None, "v2 skips nothing");
        assert_eq!(std_base64("full"), Some(vec![0x7e, 0xe9, 0x65]));
        assert_eq!(std_base64(""), Some(Vec::new()));
        for bad in ["x", "aGk", "aG=k", "a===", "aGk=aGk=", "a-b_"] {
            assert_eq!(std_base64(bad), None, "{bad}");
        }
    }

    #[test]
    fn numbers_as_go_decodes_them() {
        let mut n = 7u64;
        assert!(uint(&json!(-1), &mut n, "n").is_err());
        assert!(uint(&json!(1.5), &mut n, "n").is_err());
        uint(&Value::Null, &mut n, "n").unwrap();
        assert_eq!(n, 7);
        let mut i = 0i64;
        int(&json!(-3), &mut i, "i").unwrap();
        assert_eq!(i, -3);
        assert!(name_matches("SUBJECT_ID", "subject_id"));
        assert!(name_matches("\u{212A}ind", "kind"));
        assert!(!name_matches("subjectid", "subject_id"));
    }
}

/// JSON text as Go's `encoding/json` (v1) decodes it: each byte that does
/// not start a valid UTF-8 sequence becomes U+FFFD (Go's `utf8.DecodeRune`
/// reads one byte of it), and a `\u` escape of a surrogate that is not one
/// half of a pair becomes `\ufffd`, where a strict reader refuses both. Text
/// outside strings is left to the parser, which refuses it in either form.
pub(crate) fn v1_text(data: &[u8]) -> String {
    let mut text = String::with_capacity(data.len());
    let mut rest = data;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                text.push_str(s);
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                text.push_str(std::str::from_utf8(good).unwrap_or_default());
                text.push('\u{FFFD}');
                rest = &bad[1..];
            }
        }
    }
    let surrogate = |hex: &str| {
        u16::from_str_radix(hex, 16)
            .ok()
            .filter(|u| (0xD800..=0xDFFF).contains(u))
    };
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_string, mut last) = (0, false, 0);
    while i < b.len() {
        match b[i] {
            b'"' => in_string = !in_string,
            b'\\' if in_string => {
                if b.get(i + 1) == Some(&b'u') && i + 6 <= b.len() {
                    if let Some(u) = text.get(i + 2..i + 6).and_then(surrogate) {
                        let low = text.get(i + 6..i + 8) == Some("\\u")
                            && text
                                .get(i + 8..i + 12)
                                .and_then(surrogate)
                                .is_some_and(|l| l >= 0xDC00);
                        if u < 0xDC00 && low {
                            i += 12;
                            continue;
                        }
                        out.push_str(&text[last..i]);
                        out.push_str("\\ufffd");
                        i += 6;
                        last = i;
                        continue;
                    }
                }
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.push_str(&text[last..]);
    out
}

#[cfg(test)]
mod v1_text_tests {
    use super::v1_text;

    #[test]
    fn replaces_what_go_replaces() {
        assert_eq!(v1_text(b"{\"a\":\"x\"}"), "{\"a\":\"x\"}");
        assert_eq!(v1_text(b"\"\xE2\x82A\""), "\"\u{FFFD}\u{FFFD}A\"");
        assert_eq!(v1_text(br#""\ud800""#), r#""\ufffd""#);
        assert_eq!(v1_text(br#""\udc00\u0041""#), r#""\ufffd\u0041""#);
        let pair = "\"\\ud83d\\ude00\"";
        assert_eq!(v1_text(pair.as_bytes()), pair, "a pair");
        assert_eq!(v1_text(br#""\ud83d\u0041""#), r#""\ufffd\u0041""#);
        assert_eq!(
            v1_text(br#""\\ud800""#),
            r#""\\ud800""#,
            "an escaped backslash"
        );
        assert_eq!(v1_text(br#"{"k\ud800":1}"#), r#"{"k\ufffd":1}"#);
    }
}
