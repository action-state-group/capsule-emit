//! The storage-driver-free record model: admission ([`prepare`]),
//! authentication ([`verify`]), the [`storage_checksum`] and the JSONL wire
//! codec, byte-compatible with the Go, TypeScript and Python stores.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{ArtifactError, Result};

/// The payload commitment (`agent_input_digest` on the wire).
pub const PAYLOAD_DIGEST: &str = "model_attestation.compute_attestation.agent_input_digest";
/// The agent output commitment.
pub const AGENT_OUTPUT_DIGEST: &str = "model_attestation.compute_attestation.agent_output_digest";
/// The effect request preimage commitment.
pub const EFFECT_REQUEST_DIGEST: &str = "effect.request_digest";
/// The effect response preimage commitment.
pub const EFFECT_RESPONSE_DIGEST: &str = "effect.response_digest";
const DIGEST_FIELDS: [&str; 4] = [
    PAYLOAD_DIGEST,
    AGENT_OUTPUT_DIGEST,
    EFFECT_REQUEST_DIGEST,
    EFFECT_RESPONSE_DIGEST,
];

const MAX_ARTIFACTS: usize = 64;
const MAX_ENVELOPE: usize = 65_535;
/// The default [`StoreOptions::max_record_bytes`].
pub const DEFAULT_MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
/// The largest [`StoreOptions::max_record_bytes`] a store accepts.
pub const MAX_RECORD_BYTES_CEILING: usize = 256 * 1024 * 1024;

/// The contract's record `class` ([`RecordClass::CAPSULE`] by default). It
/// keeps whatever string it was given, so that a record of a class this
/// library does not know decodes and is then `invalid`, and a stored value
/// still enters the [`storage_checksum`] as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordClass(Cow<'static, str>);

impl RecordClass {
    /// A producer-signed Capsule or padding record.
    pub const CAPSULE: RecordClass = RecordClass(Cow::Borrowed("capsule"));
    /// A well formed, content addressed Capsule that names no signer.
    pub const UNSIGNED_CAPSULE: RecordClass = RecordClass(Cow::Borrowed("unsigned_capsule"));
    /// Opaque bytes that nothing authenticates.
    pub const ENTRY: RecordClass = RecordClass(Cow::Borrowed("entry"));

    /// The wire and SQL spelling.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is the default class, which encodings omit.
    pub fn is_capsule(&self) -> bool {
        *self == RecordClass::CAPSULE
    }

    /// Whether a store admits this class only through [`StoreOptions::admit`].
    fn is_opt_in(&self) -> bool {
        *self == RecordClass::UNSIGNED_CAPSULE || *self == RecordClass::ENTRY
    }
}

impl Default for RecordClass {
    fn default() -> Self {
        RecordClass::CAPSULE
    }
}

impl From<String> for RecordClass {
    fn from(value: String) -> Self {
        RecordClass(Cow::Owned(value))
    }
}

impl From<&str> for RecordClass {
    fn from(value: &str) -> Self {
        RecordClass(Cow::Owned(value.to_string()))
    }
}

impl std::fmt::Display for RecordClass {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The contract's construction options. The default admits only
/// producer-signed `capsule` records from the trusted keys, up to 8 MiB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreOptions {
    /// The classes admitted besides `capsule`: any of
    /// [`RecordClass::UNSIGNED_CAPSULE`] and [`RecordClass::ENTRY`].
    pub admit: Vec<RecordClass>,
    /// Accept a Producer Envelope from any signer. The store then takes no
    /// trusted keys.
    pub any_signer: bool,
    /// The largest record `put` admits, counting Capsule, envelope and
    /// original bytes: 1 to [`MAX_RECORD_BYTES_CEILING`]. Reads ignore it.
    pub max_record_bytes: usize,
}

impl Default for StoreOptions {
    fn default() -> Self {
        StoreOptions {
            admit: Vec::new(),
            any_signer: false,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        }
    }
}

/// Availability, not authenticity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionState {
    Present,
    Purged,
    NeverRetained,
}

impl RetentionState {
    /// The wire and SQL spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            RetentionState::Present => "present",
            RetentionState::Purged => "purged",
            RetentionState::NeverRetained => "never_retained",
        }
    }

    /// Parses the wire and SQL spelling.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "present" => Some(RetentionState::Present),
            "purged" => Some(RetentionState::Purged),
            "never_retained" => Some(RetentionState::NeverRetained),
            _ => None,
        }
    }
}

/// An exact original. An empty `binding` means NOT authenticated by the
/// Capsule. `content` is `None` when absent; `Some(vec![])` is present and
/// empty. `content_sha256` protects exact-byte storage integrity, not
/// authorship. Field order is the JSONL wire order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binding: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_opt_b64",
        deserialize_with = "de_opt_b64"
    )]
    pub content: Option<Vec<u8>>,
    pub state: RetentionState,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_sha256: String,
}

/// A Capsule with one Producer Envelope and its declared originals.
///
/// An `unsigned_capsule` has an empty `producer_envelope`. An `entry` has one
/// too, and no artifacts: its `capsule` is opaque bytes that nothing
/// authenticates, kept under the `capsule_id` the caller names. Field order is
/// the JSONL wire order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub capsule_id: String,
    #[serde(default, skip_serializing_if = "RecordClass::is_capsule")]
    pub class: RecordClass,
    #[serde(serialize_with = "ser_b64", deserialize_with = "de_b64")]
    pub capsule: Vec<u8>,
    #[serde(serialize_with = "ser_b64", deserialize_with = "de_b64")]
    pub producer_envelope: Vec<u8>,
    pub artifacts: Vec<Artifact>,
}

/// Separates a verified preimage from an unbound attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactVerification {
    pub state: RetentionState,
    pub bound: bool,
    pub verified: bool,
}

fn ser_b64<S: Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(bytes))
}

fn ser_opt_b64<S: Serializer>(
    bytes: &Option<Vec<u8>>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => ser_b64(b, s),
        None => s.serialize_none(),
    }
}

fn de_b64<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
    let text = String::deserialize(d)?;
    STANDARD.decode(text).map_err(de::Error::custom)
}

fn de_opt_b64<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<Vec<u8>>, D::Error> {
    de_b64(d).map(Some)
}

/// Reports whether `value` is a valid namespace or artifact name.
pub fn valid_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Reports whether `value` is 64 lowercase hex characters.
pub fn valid_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Rejects duplicate object keys at any depth; serde_json and the AAC decoder
/// both keep the last duplicate, while the Go and TypeScript decoders reject.
struct NoDuplicates;

impl<'de> DeserializeSeed<'de> for NoDuplicates {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NoDuplicates {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
        while seq.next_element_seed(NoDuplicates)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate object key"));
            }
            map.next_value_seed(NoDuplicates)?;
        }
        Ok(())
    }
}

/// Decodes strict JSON: UTF-8, no duplicate keys, no trailing data, as the Go
/// and TypeScript decoders require. Numbers keep their source text.
pub fn decode_strict_json(data: &[u8]) -> std::result::Result<Value, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    NoDuplicates
        .deserialize(&mut deserializer)
        .map_err(|e| e.to_string())?;
    agent_action_capsule::verify::decode_capsule_json(data).map_err(|e| e.to_string())
}

fn digest_at(capsule: &Value, binding: &str) -> Result<String> {
    if !DIGEST_FIELDS.contains(&binding) {
        return Err(ArtifactError::Invalid(format!(
            "unsupported digest field {binding}"
        )));
    }
    let mut value = capsule;
    for key in binding.split('.') {
        value = value
            .as_object()
            .and_then(|o| o.get(key))
            .ok_or_else(|| ArtifactError::Invalid(format!("missing {binding}")))?;
    }
    match value.as_str() {
        Some(digest) if valid_id(digest) => Ok(digest.to_string()),
        _ => Err(ArtifactError::Invalid(format!("malformed {binding}"))),
    }
}

/// The `record_type` of a padding record (Evidence Layer -00, "What a
/// Checkpoint Reveals"): a log leaf that is not a Capsule. A store admits it
/// beside Capsules, so `get` can return one; a caller that needs a Capsule
/// checks `record_type` ([`is_padding`]).
pub const PADDING_RECORD_TYPE: &str = "padding";

/// A stored padding record's closed member set, as AAC's padding vectors pin
/// it (the local-only `signature` and `key_id` are not stored).
const PADDING_MEMBERS: [&str; 4] = ["capsule_id", "record_type", "epistemic_type", "store_nonce"];

/// Whether decoded record bytes are a padding record.
pub fn is_padding(capsule: &Value) -> bool {
    capsule.get("record_type").and_then(Value::as_str) == Some(PADDING_RECORD_TYPE)
}

/// AAC format 4 with `canonicalization_id: "jcs"`, Class 1, and a computed
/// Capsule ID equal to `capsule_id`.
fn verify_capsule(capsule_id: &str, capsule: &Value) -> Result<()> {
    let profile_ok = capsule.get("format_version").and_then(Value::as_str) == Some("4")
        && capsule.get("canonicalization_id").and_then(Value::as_str) == Some("jcs");
    if !profile_ok {
        return Err(ArtifactError::Invalid(
            "capsule verification: only AAC format 4 with canonicalization_id \"jcs\"".into(),
        ));
    }
    let class1 = agent_action_capsule::verify::verify(capsule, None);
    if !class1.ok || class1.capsule_id.as_deref() != Some(capsule_id) {
        let codes: Vec<&str> = class1
            .findings
            .iter()
            .filter(|f| f.severity == "error")
            .map(|f| f.code.as_str())
            .collect();
        return Err(ArtifactError::Invalid(format!(
            "capsule verification: {}",
            codes.join(",")
        )));
    }
    Ok(())
}

/// A padding record: exactly its four members, `epistemic_type`
/// `producer_claim`, a 64-lowercase-hex `store_nonce`, and a `capsule_id` that
/// is the JSON-DIGEST of the record without `capsule_id`.
fn verify_padding(capsule_id: &str, padding: &Value) -> Result<()> {
    let object = padding
        .as_object()
        .ok_or_else(|| ArtifactError::Invalid("padding record is not an object".into()))?;
    if let Some(extra) = object
        .keys()
        .find(|k| !PADDING_MEMBERS.contains(&k.as_str()))
    {
        return Err(ArtifactError::Invalid(format!(
            "padding record carries {extra:?}"
        )));
    }
    if object.get("epistemic_type").and_then(Value::as_str) != Some("producer_claim") {
        return Err(ArtifactError::Invalid(
            "padding record epistemic_type".into(),
        ));
    }
    if !object
        .get("store_nonce")
        .and_then(Value::as_str)
        .is_some_and(valid_id)
    {
        return Err(ArtifactError::Invalid("padding record store_nonce".into()));
    }
    let mut body = object.clone();
    body.remove("capsule_id");
    let computed = agent_action_capsule::canonical::json_digest(&Value::Object(body)).ok();
    if object.get("capsule_id").and_then(Value::as_str) != Some(capsule_id)
        || computed.as_deref() != Some(capsule_id)
    {
        return Err(ArtifactError::Invalid("padding record capsule id".into()));
    }
    Ok(())
}

/// A class this library does not know is `invalid`; one it knows but `admit`
/// does not name is `unsupported`. `capsule` is always admitted. For a backend
/// of your own, it is the first step of `put`.
pub fn check_class(class: &RecordClass, admit: &[RecordClass]) -> Result<()> {
    if class.is_capsule() {
        return Ok(());
    }
    if !class.is_opt_in() {
        return Err(ArtifactError::Invalid("record class".into()));
    }
    if !admit.contains(class) {
        return Err(ArtifactError::Unsupported(format!(
            "the store does not admit {class} records"
        )));
    }
    Ok(())
}

/// Authenticates the Capsule, authorizes its signer against the caller's
/// trusted keys and verifies every available bound original. It does not
/// verify CLL inclusion, external references or business correctness. It
/// admits only `capsule` records; [`verify_with`] takes options.
pub fn verify(
    record: &Record,
    trusted: &[[u8; 32]],
) -> Result<BTreeMap<String, ArtifactVerification>> {
    verify_record(record, trusted, &[], false)
}

/// [`verify`] under `options`: it checks the record as its class requires. A
/// `capsule` from any signer passes with `any_signer`. The other classes are
/// refused unless `admit` names them, because they carry no signature: an
/// `unsigned_capsule` only has its content checked, and an `entry` is not
/// checked at all. `admit` and `any_signer` are validated as a constructor
/// validates them; `max_record_bytes` limits admission, not verification.
pub fn verify_with(
    record: &Record,
    trusted: &[[u8; 32]],
    options: &StoreOptions,
) -> Result<BTreeMap<String, ArtifactVerification>> {
    check_admit(&options.admit)?;
    if options.any_signer && !trusted.is_empty() {
        return Err(ArtifactError::Invalid(
            "any_signer takes no trusted keys".into(),
        ));
    }
    verify_record(record, trusted, &options.admit, options.any_signer)
}

fn verify_record(
    record: &Record,
    trusted: &[[u8; 32]],
    admit: &[RecordClass],
    any_signer: bool,
) -> Result<BTreeMap<String, ArtifactVerification>> {
    check_class(&record.class, admit)?;
    if !valid_id(&record.capsule_id) {
        return Err(ArtifactError::Invalid("capsule id".into()));
    }
    if !record.class.is_capsule() && !record.producer_envelope.is_empty() {
        return Err(ArtifactError::Invalid(format!(
            "an {} record has no producer envelope",
            record.class
        )));
    }
    if record.class == RecordClass::ENTRY {
        if !record.artifacts.is_empty() {
            return Err(ArtifactError::Invalid(
                "an entry record has no artifacts".into(),
            ));
        }
        return Ok(BTreeMap::new());
    }
    let capsule = decode_strict_json(&record.capsule)
        .map_err(|e| ArtifactError::Invalid(format!("capsule verification: {e}")))?;
    // Only a signed record can be padding.
    if record.class.is_capsule() && is_padding(&capsule) {
        verify_padding(&record.capsule_id, &capsule)?;
    } else {
        verify_capsule(&record.capsule_id, &capsule)?;
    }
    if record.class.is_capsule() {
        verify_signer(record, trusted, any_signer)?;
    }
    verify_artifacts(record, &capsule)
}

fn verify_signer(record: &Record, trusted: &[[u8; 32]], any_signer: bool) -> Result<()> {
    let envelope =
        agent_action_capsule::envelope::verify(&record.capsule_id, &record.producer_envelope);
    if !envelope.ok {
        let codes: Vec<&str> = envelope.findings.iter().map(|f| f.code.as_str()).collect();
        return Err(ArtifactError::Invalid(format!(
            "envelope: {}",
            codes.join(",")
        )));
    }
    if !any_signer && !trusted.iter().any(|k| k[..] == envelope.public_key[..]) {
        return Err(ArtifactError::UntrustedSigner);
    }
    Ok(())
}

fn verify_artifacts(
    record: &Record,
    capsule: &Value,
) -> Result<BTreeMap<String, ArtifactVerification>> {
    let mut results = BTreeMap::new();
    for a in &record.artifacts {
        if !valid_name(&a.name) {
            return Err(ArtifactError::Invalid("artifact name".into()));
        }
        if results.contains_key(&a.name) {
            return Err(ArtifactError::Invalid(format!(
                "duplicate artifact {}",
                a.name
            )));
        }
        let committed = if a.binding.is_empty() {
            String::new()
        } else {
            digest_at(capsule, &a.binding)?
        };
        let mut verified = false;
        match a.state {
            RetentionState::Present => {
                let content = a.content.as_ref().ok_or_else(|| {
                    ArtifactError::Invalid(format!("missing content for {}", a.name))
                })?;
                if !a.content_sha256.is_empty() && a.content_sha256 != sha256_hex(content) {
                    return Err(ArtifactError::Corrupt(a.name.clone()));
                }
                if !a.binding.is_empty() {
                    let digest = decode_strict_json(content)
                        .ok()
                        .and_then(|v| agent_action_capsule::canonical::json_digest(&v).ok());
                    if digest.as_deref() != Some(committed.as_str()) {
                        return Err(ArtifactError::DigestMismatch(format!(
                            "{} ({})",
                            a.name, a.binding
                        )));
                    }
                    verified = true;
                }
            }
            RetentionState::Purged => {
                if a.content.is_some() || !valid_id(&a.content_sha256) {
                    return Err(ArtifactError::Invalid("invalid purge tombstone".into()));
                }
            }
            RetentionState::NeverRetained => {
                if a.content.is_some() || !a.content_sha256.is_empty() {
                    return Err(ArtifactError::Invalid("never-retained content".into()));
                }
            }
        }
        results.insert(
            a.name.clone(),
            ArtifactVerification {
                state: a.state,
                bound: !a.binding.is_empty(),
                verified,
            },
        );
    }
    Ok(results)
}

#[derive(Serialize)]
struct ChecksumArtifact<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    binding: &'a str,
    state: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    content_sha256: &'a str,
}

#[derive(Serialize)]
struct ChecksumRecord<'a> {
    capsule_id: &'a str,
    #[serde(skip_serializing_if = "RecordClass::is_capsule")]
    class: &'a RecordClass,
    #[serde(serialize_with = "ser_b64")]
    capsule: &'a [u8],
    #[serde(serialize_with = "ser_b64")]
    producer_envelope: &'a [u8],
    artifacts: Vec<ChecksumArtifact<'a>>,
}

/// The contract's storage checksum: commits the class (when not `capsule`),
/// the exact Capsule, envelope and
/// complete artifact inventory with each original's SHA-256, unchanged by
/// purge. It is NOT a producer authentication claim.
pub fn storage_checksum(record: &Record) -> String {
    checksum_of(
        &record.capsule_id,
        &record.class,
        &record.capsule,
        &record.producer_envelope,
        record.artifacts.iter().map(|a| {
            (
                a.name.as_str(),
                a.binding.as_str(),
                a.state.as_str(),
                a.content_sha256.as_str(),
            )
        }),
    )
}

/// The storage checksum over raw inventory rows, with states as stored text:
/// `(name, binding, state, content_sha256)`.
fn checksum_of<'a>(
    capsule_id: &str,
    class: &RecordClass,
    capsule: &[u8],
    producer_envelope: &[u8],
    rows: impl Iterator<Item = (&'a str, &'a str, &'a str, &'a str)>,
) -> String {
    let mut artifacts: Vec<ChecksumArtifact> = rows
        .map(|(name, binding, state, content_sha256)| ChecksumArtifact {
            name,
            binding,
            state: if state == "purged" { "present" } else { state },
            content_sha256,
        })
        .collect();
    artifacts.sort_by(|x, y| x.name.as_bytes().cmp(y.name.as_bytes()));
    let encoded = serde_json::to_vec(&ChecksumRecord {
        capsule_id,
        class,
        capsule,
        producer_envelope,
        artifacts,
    })
    .expect("checksum preimage serializes");
    sha256_hex(&encoded)
}

/// An artifact row as a SQL backend reads it, with the state as stored text.
#[cfg(any(feature = "sqlite", feature = "mysql", feature = "postgres"))]
pub(crate) struct StoredArtifact {
    pub name: String,
    pub binding: String,
    pub content: Option<Vec<u8>>,
    pub content_sha256: String,
    pub state: String,
}

#[cfg(any(feature = "sqlite", feature = "mysql", feature = "postgres"))]
/// Builds a record from SQL rows, checking the stored checksum over the rows
/// as stored (`corrupt` on a mismatch) before a state this codec cannot
/// represent is reported (`invalid`), in the contract's order.
pub(crate) fn from_rows(
    capsule_id: &str,
    class: RecordClass,
    capsule: Vec<u8>,
    producer_envelope: Vec<u8>,
    rows: Vec<StoredArtifact>,
    expected_checksum: &str,
) -> Result<Record> {
    let checksum = checksum_of(
        capsule_id,
        &class,
        &capsule,
        &producer_envelope,
        rows.iter().map(|a| {
            (
                a.name.as_str(),
                a.binding.as_str(),
                a.state.as_str(),
                a.content_sha256.as_str(),
            )
        }),
    );
    if checksum != expected_checksum {
        return Err(ArtifactError::Corrupt("record checksum".into()));
    }
    let artifacts = rows
        .into_iter()
        .map(|a| {
            Ok(Artifact {
                state: RetentionState::parse(&a.state)
                    .ok_or_else(|| ArtifactError::Invalid("retention state".into()))?,
                name: a.name,
                binding: a.binding,
                content: a.content,
                content_sha256: a.content_sha256,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Record {
        capsule_id: capsule_id.to_string(),
        class,
        capsule,
        producer_envelope,
        artifacts,
    })
}

/// Copies the caller's record, fills exact-byte checksums and enforces the v1
/// admission limits, with the default size limit. It does not authenticate a
/// producer; stores also call [`verify`] with their trusted keys before
/// persisting.
pub fn prepare(record: &Record) -> Result<Record> {
    prepare_with(record, DEFAULT_MAX_RECORD_BYTES)
}

/// [`prepare`] with a configured [`StoreOptions::max_record_bytes`].
pub fn prepare_with(record: &Record, max_record_bytes: usize) -> Result<Record> {
    let mut prepared = record.clone();
    if prepared.artifacts.len() > MAX_ARTIFACTS || prepared.producer_envelope.len() > MAX_ENVELOPE {
        return Err(ArtifactError::Invalid("record limits".into()));
    }
    let mut size = prepared.capsule.len() + prepared.producer_envelope.len();
    for a in &mut prepared.artifacts {
        if a.state == RetentionState::Purged {
            return Err(ArtifactError::Purged);
        }
        size += a.content.as_ref().map_or(0, Vec::len);
        if a.state == RetentionState::Present {
            let digest = sha256_hex(a.content.as_deref().unwrap_or_default());
            if !a.content_sha256.is_empty() && a.content_sha256 != digest {
                return Err(ArtifactError::Corrupt("content checksum".into()));
            }
            a.content_sha256 = digest;
        }
    }
    if size > max_record_bytes {
        return Err(ArtifactError::Invalid(format!(
            "record exceeds {max_record_bytes} bytes"
        )));
    }
    Ok(prepared)
}

/// `record` with every present original replaced by a tombstone that keeps
/// its SHA-256.
pub fn purged(record: &Record) -> Record {
    let mut result = record.clone();
    for a in &mut result.artifacts {
        if a.state == RetentionState::Present {
            a.content = None;
            a.state = RetentionState::Purged;
        }
    }
    result
}

pub(crate) fn has_purged(record: &Record) -> bool {
    record
        .artifacts
        .iter()
        .any(|a| a.state == RetentionState::Purged)
}

/// Validates a constructor's namespace and trusted keys (the contract's
/// `construct` rules), returning the keys; for a backend of your own.
pub fn check_config<K: AsRef<[u8]>>(
    namespace: &str,
    trusted: impl IntoIterator<Item = K>,
) -> Result<Vec<[u8; 32]>> {
    check_config_with(namespace, trusted, &StoreOptions::default())
}

/// [`check_config`] with [`StoreOptions`], which it validates too. `trusted`
/// is required unless `any_signer`, and refused with it, so pinned keys are
/// never ignored.
pub fn check_config_with<K: AsRef<[u8]>>(
    namespace: &str,
    trusted: impl IntoIterator<Item = K>,
    options: &StoreOptions,
) -> Result<Vec<[u8; 32]>> {
    let configuration = || ArtifactError::Invalid("store configuration".into());
    if !valid_name(namespace) {
        return Err(configuration());
    }
    let mut trusted = trusted.into_iter().peekable();
    if options.any_signer && trusted.peek().is_some() {
        return Err(ArtifactError::Invalid(
            "any_signer takes no trusted keys".into(),
        ));
    }
    let keys = trusted
        .map(|k| {
            <[u8; 32]>::try_from(k.as_ref())
                .map_err(|_| ArtifactError::Invalid("public key size".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    if keys.is_empty() && !options.any_signer {
        return Err(configuration());
    }
    check_admit(&options.admit)?;
    if !(1..=MAX_RECORD_BYTES_CEILING).contains(&options.max_record_bytes) {
        return Err(ArtifactError::Invalid(format!(
            "max_record_bytes must be 1 to {MAX_RECORD_BYTES_CEILING}"
        )));
    }
    Ok(keys)
}

fn check_admit(admit: &[RecordClass]) -> Result<()> {
    if admit.iter().all(RecordClass::is_opt_in) {
        Ok(())
    } else {
        Err(ArtifactError::Invalid(
            "admit lists an unknown record class".into(),
        ))
    }
}

/// A built-in store's validated construction options, and the admission and
/// read checks that apply them.
#[derive(Debug, Clone)]
pub(crate) struct StoreConfig {
    trusted: Vec<[u8; 32]>,
    options: StoreOptions,
}

impl StoreConfig {
    pub fn new<K: AsRef<[u8]>>(
        namespace: &str,
        trusted: impl IntoIterator<Item = K>,
        options: StoreOptions,
    ) -> Result<Self> {
        Ok(StoreConfig {
            trusted: check_config_with(namespace, trusted, &options)?,
            options,
        })
    }

    /// The admission steps of `put` up to verification: the class, then
    /// [`prepare_with`], then verification of the prepared record.
    pub fn prepare(&self, record: &Record) -> Result<Record> {
        check_class(&record.class, &self.options.admit)?;
        let prepared = prepare_with(record, self.options.max_record_bytes)?;
        self.verify(&prepared)?;
        Ok(prepared)
    }

    /// The fail-closed checks of a read.
    pub fn verify(&self, record: &Record) -> Result<()> {
        verify_record(
            record,
            &self.trusted,
            &self.options.admit,
            self.options.any_signer,
        )?;
        Ok(())
    }
}

/// The record's one-line JSONL wire form (no trailing newline), byte-identical
/// to the Go, TypeScript and Python stores.
pub fn encode_record(record: &Record) -> String {
    serde_json::to_string(record).expect("record serializes")
}

/// Parses a JSONL wire line. A line that is not a record is
/// [`ArtifactError::Corrupt`]; a record whose retention state this codec
/// cannot represent is [`ArtifactError::Invalid`], as the contract and the
/// other languages (which carry the state as a string) report it.
pub fn decode_record(line: &[u8]) -> Result<Record> {
    serde_json::from_slice(line).map_err(|e| {
        // The same record with the state as any string: if that parses, the
        // state was the only problem.
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct AnyState {
            name: String,
            #[serde(default)]
            binding: String,
            #[serde(default, deserialize_with = "de_opt_b64")]
            content: Option<Vec<u8>>,
            // Absent, as in Go, decodes as "" and is then an invalid state.
            #[serde(default)]
            state: String,
            #[serde(default)]
            content_sha256: String,
        }
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct Lenient {
            capsule_id: String,
            #[serde(default)]
            class: String,
            #[serde(deserialize_with = "de_b64")]
            capsule: Vec<u8>,
            #[serde(deserialize_with = "de_b64")]
            producer_envelope: Vec<u8>,
            artifacts: Vec<AnyState>,
        }
        if serde_json::from_slice::<Lenient>(line).is_ok() {
            ArtifactError::Invalid("retention state".into())
        } else {
            ArtifactError::Corrupt(format!("parse failed: {e}"))
        }
    })
}
