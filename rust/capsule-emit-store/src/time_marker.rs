//! The time marker member of a record's Capsule (evidencebook#1330; Go
//! `TimeMarkerMember`, `ReadTimeMarker`).
//!
//! A record's `placement`, a Close's `placed_records` and a reproduced
//! record's `reproduction` live in its header, which a withheld bundle never
//! shows. The sealer copies them onto the Capsule itself, in the top-level
//! member [`TIME_MARKER_MEMBER`], which the Capsule id (so the Producer
//! Envelope signature) covers and every bundle carries. Its value is
//! `{"rule":1}` plus the markers the header carries: `"placement":"stated"`,
//! `"placed_records":n` (n >= 1), `"reproduction":"caller"`.
//!
//! `"rule":1` says the member is authoritative. A Capsule without the member
//! proves nothing: a record sealed before the rule keeps its markers only in
//! its header, so it is not [`TimeMarker::known`], never "unmarked".

use serde_json::{json, Map, Value};

use crate::record::Header;

/// The Capsule member that carries a record's time markers.
pub const TIME_MARKER_MEMBER: &str = "evidence_time_marker";

/// What a Capsule's [`TIME_MARKER_MEMBER`] says. `known` is false when the
/// Capsule has no member: nothing is then known about its record's time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeMarker {
    pub known: bool,
    pub placed: bool,
    pub placed_records: i64,
    pub reproduced: bool,
}

/// The member's value for `header`: every marker the header carries. A
/// header with none gets `{"rule":1}` only when `rule` is set, and no member
/// otherwise. A book's sealer always sets it (evidencebook#1336).
pub fn time_marker_for(header: &Header, rule: bool) -> Option<Value> {
    let placed_records = header.placed_records.unwrap_or(0);
    if header.placement.is_none() && placed_records == 0 && header.reproduction.is_none() && !rule {
        return None;
    }
    let mut member = Map::new();
    member.insert("rule".into(), json!(1));
    if header.placement.is_some() {
        member.insert("placement".into(), json!("stated"));
    }
    if placed_records > 0 {
        member.insert("placed_records".into(), json!(placed_records));
    }
    if header.reproduction.is_some() {
        member.insert("reproduction".into(), json!("caller"));
    }
    Some(Value::Object(member))
}

/// Read a decoded member, refusing any shape no sealer writes.
pub fn parse_time_marker(value: &Value) -> Result<TimeMarker, String> {
    const W: &str = TIME_MARKER_MEMBER;
    let Some(fields) = value.as_object() else {
        return Err(format!("{W} is not an object"));
    };
    for key in fields.keys() {
        if !matches!(
            key.as_str(),
            "rule" | "placement" | "placed_records" | "reproduction"
        ) {
            return Err(format!("{W} has the unknown member {key:?}"));
        }
    }
    if !fields.get("rule").is_some_and(|v| is_int(v, 1)) {
        return Err(format!("{W} rule is not 1"));
    }
    let mut marker = TimeMarker {
        known: true,
        ..TimeMarker::default()
    };
    if let Some(v) = fields.get("placement") {
        if v.as_str() != Some("stated") {
            return Err(format!("{W} placement is not \"stated\""));
        }
        marker.placed = true;
    }
    if let Some(v) = fields.get("reproduction") {
        if v.as_str() != Some("caller") {
            return Err(format!("{W} reproduction is not \"caller\""));
        }
        marker.reproduced = true;
    }
    if let Some(v) = fields.get("placed_records") {
        match v.as_i64() {
            Some(n) if v.is_i64() || v.is_u64() => {
                // 2^53 - 1: the largest integer every implementation reads exactly.
                if !(1..=9_007_199_254_740_991).contains(&n) {
                    return Err(format!("{W} placed_records is not a count of at least 1"));
                }
                marker.placed_records = n;
            }
            _ => return Err(format!("{W} placed_records is not a count of at least 1")),
        }
    }
    // No header carries these together: a Close is never placed, and a
    // reproduction book takes no placed records.
    if marker.placed && (marker.reproduced || marker.placed_records > 0) {
        return Err(format!("{W} names markers no record carries together"));
    }
    Ok(marker)
}

fn is_int(value: &Value, want: i64) -> bool {
    (value.is_i64() || value.is_u64()) && value.as_i64() == Some(want)
}

/// Read [`TIME_MARKER_MEMBER`] from a decoded Capsule. A Capsule without it
/// returns the default marker (`known` false), never "no markers".
pub fn read_time_marker(capsule: &Value) -> Result<TimeMarker, String> {
    match capsule.get(TIME_MARKER_MEMBER) {
        None => Ok(TimeMarker::default()),
        Some(member) => parse_time_marker(member),
    }
}

/// A member must say what the header it summarises says: the same markers,
/// none more, none fewer.
pub fn check_time_marker_header(marker: &TimeMarker, header: &Header) -> Result<(), String> {
    check_time_marker_parts(
        marker,
        header.placement.is_some(),
        header.placed_records.unwrap_or(0),
        header.reproduction.is_some(),
    )
}

/// The same check against a header read as members (a bundle's disclosed
/// header).
pub(crate) fn check_time_marker_map(
    marker: &TimeMarker,
    header: &Map<String, Value>,
) -> Result<(), String> {
    check_time_marker_parts(
        marker,
        header.contains_key("placement"),
        header
            .get("placed_records")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        header.contains_key("reproduction"),
    )
}

fn check_time_marker_parts(
    marker: &TimeMarker,
    placed: bool,
    placed_records: i64,
    reproduced: bool,
) -> Result<(), String> {
    if marker.placed != placed
        || marker.placed_records != placed_records
        || marker.reproduced != reproduced
    {
        return Err(format!(
            "{TIME_MARKER_MEMBER} disagrees with the record header's placement, placed_records or reproduction"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<TimeMarker, String> {
        parse_time_marker(&serde_json::from_str(text).unwrap())
    }

    #[test]
    fn shapes_as_go_reads_them() {
        let known = |placed, placed_records, reproduced| TimeMarker {
            known: true,
            placed,
            placed_records,
            reproduced,
        };
        assert_eq!(parsed(r#"{"rule":1}"#), Ok(known(false, 0, false)));
        assert_eq!(
            parsed(r#"{"rule":1,"placement":"stated"}"#),
            Ok(known(true, 0, false))
        );
        assert_eq!(
            parsed(r#"{"rule":1,"placed_records":3}"#),
            Ok(known(false, 3, false))
        );
        assert_eq!(
            parsed(r#"{"rule":1,"placed_records":3000000000}"#),
            Ok(known(false, 3_000_000_000, false)),
            "a count past 2^31 is a count a header can carry"
        );
        assert_eq!(
            parsed(r#"{"rule":1,"reproduction":"caller","placed_records":2}"#),
            Ok(known(false, 2, true))
        );
        for bad in [
            "[]",
            "null",
            "{}",
            r#"{"rule":2}"#,
            r#"{"rule":"1"}"#,
            r#"{"rule":1.0}"#,
            r#"{"rule":1,"extra":true}"#,
            r#"{"rule":1,"placement":"actual"}"#,
            r#"{"rule":1,"reproduction":"clock"}"#,
            r#"{"rule":1,"placed_records":0}"#,
            r#"{"rule":1,"placed_records":9007199254740992}"#,
            r#"{"rule":1,"placed_records":-1}"#,
            r#"{"rule":1,"placed_records":"2"}"#,
            r#"{"rule":1,"placement":null}"#,
            r#"{"rule":1,"placement":"stated","reproduction":"caller"}"#,
            r#"{"rule":1,"placement":"stated","placed_records":1}"#,
        ] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
    }
}
