//! Canonicalization and JSON-DIGEST (draft-mih-scitt-agent-action-capsule-04 §2, §5.1).
//!
//! A book record is sealed as an Agent Action Capsule, so a record's identity
//! (`record_id`, the I-D's "content-derived identifier") is the capsule's
//! `capsule_id` computed here, and that 32-byte value is what the book
//! appends to its commitment substrate.
//!
//! JCS, JSON-DIGEST and absent-field normalization are
//! `agent_action_capsule::canonical`'s; this module keeps the store's error
//! type and its own `capsule_id` preimage rule, which, unlike AAC's, does not
//! require `format_version` (a padding record has none).

use agent_action_capsule::canonical::{self as aac, CanonicalError};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub use agent_action_capsule::canonical::{CANONICALIZATION_JCS, MAX_SAFE_INTEGER};

#[derive(Debug, thiserror::Error)]
pub enum JcsError {
    #[error("JSON floating-point value in a digest-bearing field; §5.1 requires exact decimal strings for monetary/quantity values")]
    FloatInDigest,
    #[error("integer {0} is outside the safe range +/-{MAX_SAFE_INTEGER}; represent large integers as exact decimal strings (§5.1)")]
    UnsafeInteger(i128),
    #[error("value is not JSON-serializable here")]
    NotSerializable,
}

/// Absent-field normalization (§2): remove members whose value is null, an empty
/// array, or an empty object, bottom-up. A compat export for the withdrawn
/// `jcs-n`; never called by [`json_digest`] or [`compute_capsule_id`].
pub fn normalize(v: &Value) -> Value {
    aac::normalize(v)
}

/// RFC 8785 JCS serialization of `v` as UTF-8 bytes (no normalization). A value
/// nested more than 128 levels deep is [`JcsError::NotSerializable`].
pub fn jcs(v: &Value) -> Result<Vec<u8>, JcsError> {
    aac::jcs(v).map_err(|e| match e {
        CanonicalError::Float(_) => JcsError::FloatInDigest,
        // An integer wider than 64 bits has no i128 to name here and reads as
        // a float, as it always has.
        CanonicalError::UnsafeInt(_) => first_unsafe_integer(v)
            .flatten()
            .map_or(JcsError::FloatInDigest, JcsError::UnsafeInteger),
        _ => JcsError::NotSerializable,
    })
}

/// The first unsafe integer in `v`, in the serializer's order: the one it
/// refused. `Some(None)` when it does not fit 64 bits. Called only on a value
/// [`aac::jcs`] walked, so its depth is bounded.
fn first_unsafe_integer(v: &Value) -> Option<Option<i128>> {
    match v {
        Value::Number(n) if !aac::is_float(n) && aac::is_unsafe_int(n) => Some(
            n.as_i64()
                .map(i128::from)
                .or_else(|| n.as_u64().map(i128::from)),
        ),
        Value::Array(items) => items.iter().find_map(first_unsafe_integer),
        // Members in UTF-16 order, as JCS writes them.
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            members
                .into_iter()
                .find_map(|(_, v)| first_unsafe_integer(v))
        }
        _ => None,
    }
}

/// JSON-DIGEST (§2): lowercase-hex SHA-256 of plain JCS(v) -- no normalization.
pub fn json_digest(v: &Value) -> Result<String, JcsError> {
    let bytes = jcs(v)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Producer-envelope bookkeeping fields that are NEVER part of any
/// `capsule_id` preimage, under any format (mirrors `canonical.LOCAL_ONLY_FIELDS`):
/// the COSE_Sign1 producer envelope's signature/key_id are attached to a
/// ledger line AFTER `capsule_id` is computed -- you cannot hash a signature
/// into the id it signs.
pub const LOCAL_ONLY_FIELDS: &[&str] = &["signature", "key_id"];

/// Recompute `capsule_id` (§5.1, draft-04): the JSON-DIGEST of the capsule
/// with `capsule_id` and the local-only producer-envelope fields removed.
/// Under plain JCS, every other member -- including `chain` and
/// `references` -- participates in the preimage (mirrors
/// `canonical.compute_capsule_id`, minus its format_version/canonicalization_id
/// gating, which is a verifier's job, not the digest primitive's).
pub fn compute_capsule_id(capsule: &Value) -> Result<String, JcsError> {
    let obj = capsule.as_object().ok_or(JcsError::NotSerializable)?;
    let mut canonical = Map::new();
    for (k, v) in obj {
        if k != "capsule_id" && !LOCAL_ONLY_FIELDS.contains(&k.as_str()) {
            canonical.insert(k.clone(), v.clone());
        }
    }
    json_digest(&Value::Object(canonical))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_drops_null_and_empty() {
        let v = json!({"a": null, "b": [], "c": {}, "d": "keep", "e": {"f": null}});
        assert_eq!(normalize(&v), json!({"d": "keep"}));
    }

    #[test]
    fn jcs_sorts_object_keys() {
        let v = json!({"b": 1, "a": 2});
        assert_eq!(jcs(&v).unwrap(), b"{\"a\":2,\"b\":1}");
    }

    #[test]
    fn jcs_names_the_unsafe_integer() {
        let v = json!({"a": [1, 9_007_199_254_740_992u64]});
        assert!(matches!(
            jcs(&v),
            Err(JcsError::UnsafeInteger(9_007_199_254_740_992))
        ));
    }

    #[test]
    fn jcs_names_the_first_unsafe_integer_in_utf16_key_order() {
        let v =
            json!({"\u{e000}": 9_007_199_254_740_993u64, "\u{10000}": 9_007_199_254_740_992u64});
        assert!(matches!(
            jcs(&v),
            Err(JcsError::UnsafeInteger(9_007_199_254_740_992))
        ));
    }

    #[test]
    fn jcs_reads_a_wider_than_64_bit_integer_first_as_a_float() {
        let v: Value = serde_json::from_str("[18446744073709551616, 9007199254740992]").unwrap();
        assert!(matches!(jcs(&v), Err(JcsError::FloatInDigest)));
    }

    #[test]
    fn jcs_rejects_nesting_past_the_shared_limit() {
        let mut v = json!(1);
        for _ in 0..200 {
            v = json!([v]);
        }
        assert!(matches!(jcs(&v), Err(JcsError::NotSerializable)));
    }

    #[test]
    fn jcs_rejects_float() {
        let v = json!({"a": 1.5});
        assert!(matches!(jcs(&v), Err(JcsError::FloatInDigest)));
    }

    #[test]
    fn jcs_escapes_control_chars() {
        let v = json!("q\"b\\s\u{8}\t\n\u{c}\r");
        assert_eq!(jcs(&v).unwrap(), b"\"q\\\"b\\\\s\\b\\t\\n\\f\\r\"".to_vec());
    }
}
