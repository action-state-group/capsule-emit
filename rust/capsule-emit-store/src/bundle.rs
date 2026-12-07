//! Reading a verified Evidence Bundle (Go `VerifyBundle`, `bundle.go`): what a
//! relying party learns from a bundle once the neutral Evidence Bundle
//! verifier (agent-action-capsule's `bundle::verify_bundle`, which Go's
//! `aacbundle.VerifyBundle` mirrors) has checked it. The bundle's limits, the
//! keys it may hold, its anchor, its records' disclosed headers and its
//! disclosed payloads are read as Go reads them, so a bundle one accepts the
//! other accepts. Building a bundle is Go's (evidencebook#636).

use std::collections::{BTreeMap, BTreeSet};

use agent_action_capsule::bundle as aacbundle;
use agent_action_capsule::canonical as aac_canonical;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::gojson;
use crate::gojson_fold::SIMPLE_FOLD_LEAST;
use crate::record::{is_digest, EpistemicType, LinkType, REPRODUCTION_CLOCK_CALLER};
use crate::respond::DEFAULT_MAX_ANSWER_ITEMS;
use crate::time_marker::{check_time_marker_map, read_time_marker, TimeMarker, TIME_MARKER_MEMBER};

/// The disclosure member a bundle discloses a record's header under (Go
/// `HeaderMember`).
pub const HEADER_MEMBER: &str = "agent_input";
/// The top-level Capsule member through which a capsule its caller sealed
/// carries its own record header (Go `RecordHeaderMember`).
pub const RECORD_HEADER_MEMBER: &str = "evidence_record_header";
/// The bundle extension holding disclosed payloads by digest (Go
/// `ExtensionPayloads`).
pub const EXTENSION_PAYLOADS: &str = "evidencebook/payloads";
/// The status the Evidence Bundle verifier gives a disclosed member that
/// matches its commitment (agent-action-capsule's `disclosure.Match`).
const DISCLOSURE_MATCH: &str = "disclosure_match";
/// The only field commitment algorithm (Go `CommitAlgNonce256`).
const COMMIT_ALG_NONCE256: &str = "sha256-jcs-nonce256";

/// The most bytes a bundle may hold (Go `MaxBundleBytes`).
pub const MAX_BUNDLE_BYTES: usize = 64 << 20;
/// The most values a bundle may hold in all, counted as its arrays, objects
/// and commas outside strings (Go `MaxBundleValues`), checked before it is
/// decoded.
pub const MAX_BUNDLE_VALUES: usize = 5_000_000;
/// The deepest a bundle may nest arrays and objects (Go `MaxReplyDepth`).
pub const MAX_BUNDLE_DEPTH: usize = 32;
/// The most witness receipts a bundle's checkpoint may carry (Go
/// `MaxReplyReceipts`).
pub const MAX_BUNDLE_RECEIPTS: usize = 64;

/// A bundle that is not one a relying party may read (Go `ErrInvalid`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid: {0}")]
pub struct BundleError(pub String);

fn invalid<T>(message: impl Into<String>) -> Result<T, BundleError> {
    Err(BundleError(message.into()))
}

/// The bundle's anchor as it states it (Go `BundleCheckpoint`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleCheckpoint {
    pub log_id: String,
    pub root: String,
    pub mmr_size: u64,
    pub cose: String,
}

/// The status of each Evidence Bundle verifier claim (Go `BundleClaims`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleClaims {
    pub graph_closure: String,
    pub interval_coverage: String,
    pub per_record_membership: String,
}

/// One record read from a verified bundle (Go `PeerRecord`). `header` is
/// `None` when the bundle withheld it; `header_verified` is true only when
/// the disclosed header hashes to the digest the record's capsule commits,
/// or the capsule, verified, carries the header itself.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerRecord {
    pub record_id: String,
    pub seq: u64,
    /// The header's members, as disclosed.
    pub header: Option<Map<String, Value>>,
    pub header_verified: bool,
    pub capsule_ok: bool,
    /// What the record's capsule says about its time
    /// ([`TIME_MARKER_MEMBER`]), whether or not the bundle shows the header.
    /// A capsule without the member is not `known`: its record may still be
    /// placed or reproduced.
    pub time_marker: TimeMarker,
}

/// What a relying party learns from a bundle (Go `VerifiedBundle`).
/// `anchor_authenticated` means the checkpoint statement verifies under the
/// key it names (`anchor_key_id`); whether that key belongs to the party the
/// relying party expects is the relying party's check.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VerifiedBundle {
    pub digest: String,
    pub bytes: Vec<u8>,
    pub log_id: String,
    pub anchor: BundleCheckpoint,
    pub anchor_authenticated: bool,
    pub anchor_key_id: String,
    pub anchor_statement: Vec<u8>,
    /// The witness receipts the checkpoint carries, each as its JCS; nothing
    /// here verifies them.
    pub witnesses: Vec<Vec<u8>>,
    pub interval_first: u64,
    pub interval_last: u64,
    pub records: Vec<PeerRecord>,
    pub payloads: BTreeMap<String, Vec<u8>>,
    /// Each extension's JCS, by name: covered by the bundle digest, but the
    /// producer's statements.
    pub extensions: BTreeMap<String, Vec<u8>>,
    pub findings: Vec<String>,
    pub claims: BundleClaims,
}

impl VerifiedBundle {
    /// `Ok` only when all three claims passed and every record's capsule
    /// verified (Go `FullyVerified`).
    pub fn fully_verified(&self) -> Result<(), BundleError> {
        for (name, status) in [
            ("graph closure", &self.claims.graph_closure),
            ("interval coverage", &self.claims.interval_coverage),
            ("per-record membership", &self.claims.per_record_membership),
        ] {
            if status != "pass" {
                return invalid(format!("bundle {name} is {status:?}, not pass"));
            }
        }
        if let Some(r) = self.records.iter().find(|r| !r.capsule_ok) {
            return invalid(format!(
                "bundle record {} does not verify as a capsule",
                r.record_id
            ));
        }
        Ok(())
    }

    /// Whether the bundle proves `seq` is inside its authenticated interval
    /// (Go `Covers`).
    pub fn covers(&self, seq: u64) -> bool {
        self.anchor_authenticated && seq >= self.interval_first && seq <= self.interval_last
    }
}

/// Go's `jsonDepthOver`: whether JSON text nests arrays and objects deeper
/// than `limit`, scanning the octets without decoding them.
fn depth_over(data: &[u8], limit: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &c in data {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'[' || c == b'{' {
            depth += 1;
            if depth > limit {
                return true;
            }
        } else if c == b']' || c == b'}' {
            depth = depth.saturating_sub(1);
        }
    }
    false
}

/// Whether JSON text holds more values than `limit`, counted as arrays,
/// objects and commas outside strings (Go `jsonValuesOver`).
fn values_over(data: &[u8], limit: usize) -> bool {
    let (mut values, mut in_string, mut escaped) = (0usize, false, false);
    for &c in data {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'[' || c == b'{' || c == b',' {
            values += 1;
            if values > limit {
                return true;
            }
        }
    }
    false
}

/// Go's `foldKey`: each rune as the least rune of its simple-fold orbit.
fn fold_key(key: &str) -> String {
    key.chars()
        .map(|c| {
            SIMPLE_FOLD_LEAST
                .binary_search_by_key(&(c as u32), |&(r, _)| r)
                .ok()
                .and_then(|i| char::from_u32(SIMPLE_FOLD_LEAST[i].1))
                .unwrap_or(c)
        })
        .collect()
}

/// Go's `rejectFoldedKeys`: no object, at any depth, holds two keys that
/// differ only by case.
fn reject_folded_keys(v: &Value, path: &str) -> Result<(), BundleError> {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            let mut seen: BTreeMap<String, &str> = BTreeMap::new();
            for key in keys {
                let folded = fold_key(key);
                if let Some(other) = seen.get(&folded) {
                    return invalid(format!(
                        "{path} holds keys {other:?} and {key:?} that differ only by case"
                    ));
                }
                seen.insert(folded, key);
                reject_folded_keys(&o[key], &format!("{path}.{key}"))?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                reject_folded_keys(item, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Go's `jsonNode.uint`: a number written as a non-negative integer within
/// the safe range.
fn node_uint(v: Option<&Value>) -> Option<u64> {
    let Some(Value::Number(n)) = v else {
        return None;
    };
    if aac_canonical::is_float(n) || aac_canonical::is_unsafe_int(n) {
        return None;
    }
    n.to_string()
        .parse::<i64>()
        .ok()
        .and_then(|i| u64::try_from(i).ok())
}

fn jcs(v: &Value) -> Result<Vec<u8>, BundleError> {
    aac_canonical::jcs(v).map_err(|e| BundleError(e.to_string()))
}

/// Go's `base64.RawURLEncoding.DecodeString`: unpadded base64url, carriage
/// returns and newlines skipped.
pub(crate) fn raw_url_base64(s: &str) -> Option<Vec<u8>> {
    let text: Vec<u8> = s.bytes().filter(|&c| c != b'\r' && c != b'\n').collect();
    if text.len() % 4 == 1 {
        return None;
    }
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for q in text.chunks(4) {
        let mut n = 0u32;
        for &c in q {
            n = n << 6 | value(c)?;
        }
        n <<= 6 * (4 - q.len()) as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..q.len() - 1]);
    }
    Some(out)
}

/// The anchor a checkpoint statement names, as Go's
/// `checkpointFromStatement` reads it: its signature verifies under the key
/// it carries, and its size is a complete MMR.
struct StatementCheckpoint {
    log_id: String,
    root: String,
    tree_size: u64,
    key_id: String,
}

fn checkpoint_from_statement(statement: &[u8]) -> Result<StatementCheckpoint, BundleError> {
    let verified = cll::checkpoint::verify_checkpoint_cose_offline(statement);
    let decoded = match verified.decoded {
        Some(d) if verified.ok => d,
        _ => {
            return invalid(format!(
                "checkpoint statement: {}",
                verified.errors.join("; ")
            ))
        }
    };
    if cll::mmr::leaf_count(decoded.mmr_size).is_err() {
        return invalid(format!(
            "checkpoint size {} is not a complete MMR",
            decoded.mmr_size
        ));
    }
    Ok(StatementCheckpoint {
        log_id: decoded.log_id,
        root: decoded.root,
        tree_size: decoded.mmr_size,
        key_id: decoded.key_id,
    })
}

/// Go's `strictHeader`: a disclosed header, decoded as Go decodes it into its
/// `Header` (exact member names, as re-encoding must give the same JCS),
/// that re-encodes to exactly what was disclosed and passes the header
/// rules (`validateHeader`).
pub(crate) fn strict_header(raw: &Value) -> Result<Map<String, Value>, String> {
    let header = go_header(raw)?;
    let want = jcs(raw).map_err(|e| e.0)?;
    let got = jcs(&Value::Object(header.clone())).map_err(|e| e.0)?;
    if got != want {
        return Err("value does not re-encode to what was disclosed".into());
    }
    validate_header(&header)?;
    Ok(header)
}

/// Checks an Evidence Bundle and reads it (Go `VerifyBundle`). It refuses a
/// bundle past the limits, one that is not a JSON object, one holding two
/// keys that differ only by case, and one any verifier claim fails; a claim
/// that is "withheld" or "unverified" is reported in `claims` and
/// `findings`, and [`VerifiedBundle::fully_verified`] says whether
/// everything passed.
pub fn verify_bundle(data: &[u8]) -> Result<VerifiedBundle, BundleError> {
    if data.len() > MAX_BUNDLE_BYTES {
        return invalid(format!(
            "limit: bundle bytes: {} over {MAX_BUNDLE_BYTES}",
            data.len()
        ));
    }
    if depth_over(data, MAX_BUNDLE_DEPTH) {
        return invalid(format!("limit: bundle depth: over {MAX_BUNDLE_DEPTH}"));
    }
    if values_over(data, MAX_BUNDLE_VALUES) {
        return invalid(format!("limit: bundle values: over {MAX_BUNDLE_VALUES}"));
    }
    // Go's decodeJSON (encoding/json v1) replaces invalid UTF-8 and lone
    // surrogates rather than refusing them.
    let decoded: Value = serde_json::from_str(&gojson::v1_text(data))
        .map_err(|e| BundleError(format!("bundle JSON: {e}")))?;
    let Value::Object(tree) = &decoded else {
        return invalid("bundle is not a JSON object");
    };
    reject_folded_keys(&decoded, "$")?;
    let items = |v: Option<&Value>| v.and_then(Value::as_array).map(Vec::len).unwrap_or(0);
    let records_n = items(tree.get("records"));
    if records_n > DEFAULT_MAX_ANSWER_ITEMS {
        return invalid(format!(
            "limit: records: {records_n} over {DEFAULT_MAX_ANSWER_ITEMS}"
        ));
    }
    let receipts = items(tree.get("checkpoint").and_then(|c| c.get("witnesses")));
    if receipts > MAX_BUNDLE_RECEIPTS {
        return invalid(format!(
            "limit: witness receipts: {receipts} over {MAX_BUNDLE_RECEIPTS}"
        ));
    }
    let result = aacbundle::verify_bundle(&decoded);
    let mut out = VerifiedBundle {
        bytes: data.to_vec(),
        claims: BundleClaims {
            graph_closure: result.graph_closure.status.clone(),
            interval_coverage: result.interval_coverage.status.clone(),
            per_record_membership: result.per_record_membership.status.clone(),
        },
        digest: result.bundle_digest.clone().unwrap_or_default(),
        ..Default::default()
    };
    for claim in [
        &result.graph_closure,
        &result.interval_coverage,
        &result.per_record_membership,
    ] {
        if claim.status == "fail" {
            return invalid(format!("bundle verification failed: {:?}", claim.findings));
        }
        out.findings.extend(claim.findings.iter().cloned());
    }
    let certificate = tree
        .get("completeness_certificate")
        .and_then(Value::as_object);
    let checkpoint = tree.get("checkpoint").and_then(Value::as_object);
    if let (Some(certificate), Some(checkpoint)) = (certificate, checkpoint) {
        out.log_id = certificate
            .get("log_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.interval_first = node_uint(certificate.get("first_seq")).unwrap_or(0);
        out.interval_last = node_uint(certificate.get("last_seq")).unwrap_or(0);
        // A checkpoint that states a log id states it as a non-empty string.
        let log_id_stated = checkpoint.contains_key("log_id");
        if log_id_stated {
            match checkpoint.get("log_id").and_then(Value::as_str) {
                Some(id) if !id.is_empty() => out.anchor.log_id = id.to_string(),
                _ => return invalid("checkpoint log_id is not a non-empty string"),
            }
        }
        out.anchor.root = checkpoint
            .get("root")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.anchor.mmr_size = node_uint(checkpoint.get("mmr_size")).unwrap_or(0);
        out.anchor.cose = checkpoint
            .get("cose")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.anchor_authenticated = result.interval_coverage.status == "pass"
            && !result
                .interval_coverage
                .findings
                .iter()
                .any(|f| f == "checkpoint_unverified");
        if out.anchor_authenticated {
            let Some(statement) = raw_url_base64(&out.anchor.cose) else {
                return invalid("checkpoint statement: not base64url");
            };
            let cp = checkpoint_from_statement(&statement)?;
            if cp.root != out.anchor.root
                || cp.tree_size != out.anchor.mmr_size
                || cp.log_id != out.log_id
                || (log_id_stated && out.anchor.log_id != cp.log_id)
            {
                return invalid("checkpoint statement does not name the verified interval");
            }
            out.anchor_key_id = cp.key_id;
            out.anchor_statement = statement;
        }
        // A witnesses member, when present, is an array of receipts.
        if let Some(stated) = checkpoint.get("witnesses") {
            let Value::Array(receipts) = stated else {
                return invalid("checkpoint.witnesses is not an array");
            };
            for entry in receipts {
                out.witnesses.push(
                    jcs(entry).map_err(|e| BundleError(format!("witness receipt: {}", e.0)))?,
                );
            }
        }
    }
    let extensions = tree.get("extensions").and_then(Value::as_object);
    if let Some(extensions) = extensions {
        for (key, value) in extensions {
            let raw = jcs(value).map_err(|e| BundleError(format!("extension {key}: {}", e.0)))?;
            out.extensions.insert(key.clone(), raw);
        }
    }
    let matched: BTreeSet<&str> = result
        .disclosures
        .iter()
        .filter(|d| d.member == HEADER_MEMBER && d.status == DISCLOSURE_MATCH)
        .map(|d| d.capsule_id.as_str())
        .collect();
    let disclosures = tree.get("disclosures").and_then(Value::as_object);
    let memberships = certificate
        .and_then(|c| c.get("memberships"))
        .and_then(Value::as_object);
    for record in tree
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(id) = record.get("capsule_id").and_then(Value::as_str) else {
            return invalid("bundle record has no capsule_id");
        };
        let mut peer = PeerRecord {
            record_id: id.to_string(),
            seq: node_uint(
                memberships
                    .and_then(|m| m.get(id))
                    .and_then(|m| m.get("log_coordinates"))
                    .and_then(|c| c.get("seq")),
            )
            .unwrap_or(0),
            header: None,
            header_verified: false,
            capsule_ok: result.capsule_results.get(id).is_some_and(|r| r.ok),
            time_marker: read_time_marker(record)
                .map_err(|why| BundleError(format!("record {id}: {why}")))?,
        };
        if peer.time_marker.known
            && record
                .as_object()
                .and_then(|r| r.get(RECORD_HEADER_MEMBER))
                .is_some_and(Value::is_null)
        {
            return invalid(format!(
                "record {id} carries an empty {RECORD_HEADER_MEMBER} beside its {TIME_MARKER_MEMBER}"
            ));
        }
        let carried = record
            .as_object()
            .and_then(|r| r.get(RECORD_HEADER_MEMBER))
            .filter(|v| !v.is_null());
        if let Some(header) = carried {
            jcs(header).map_err(|e| BundleError(format!("carried header: {}", e.0)))?;
            match strict_header(header) {
                Ok(h) => {
                    if peer.capsule_ok {
                        peer.header = Some(h);
                        peer.header_verified = true;
                    }
                }
                Err(why) if peer.time_marker.known => {
                    return invalid(format!(
                        "record {id} shows a header that does not parse ({why}) beside its {TIME_MARKER_MEMBER}"
                    ));
                }
                Err(_) => {}
            }
        } else if let Some(header) = disclosures
            .and_then(|d| d.get(id))
            .and_then(|d| d.get(HEADER_MEMBER))
            .filter(|v| !v.is_null() && matched.contains(id))
        {
            jcs(header).map_err(|e| BundleError(format!("disclosed header: {}", e.0)))?;
            match strict_header(header) {
                Ok(h) => {
                    peer.header = Some(h);
                    peer.header_verified = true;
                }
                Err(why) if peer.time_marker.known => {
                    return invalid(format!(
                        "record {id} discloses a header that does not parse ({why}) beside its {TIME_MARKER_MEMBER}"
                    ));
                }
                Err(_) => {}
            }
        }
        if let (Some(h), true) = (&peer.header, peer.header_verified && peer.time_marker.known) {
            check_time_marker_map(&peer.time_marker, h)
                .map_err(|why| BundleError(format!("record {id}: {why}")))?;
        }
        out.records.push(peer);
    }
    if let Some(payloads) = extensions
        .and_then(|e| e.get(EXTENSION_PAYLOADS))
        .and_then(Value::as_object)
    {
        for (digest, value) in payloads {
            let Some(text) = value.as_str() else {
                return invalid(format!("disclosed payload {digest} is not a string"));
            };
            match raw_url_base64(text) {
                Some(data) if hex::encode(Sha256::digest(&data)) == *digest => {
                    out.payloads.insert(digest.clone(), data);
                }
                _ => return invalid(format!("disclosed payload does not hash to {digest}")),
            }
        }
    }
    Ok(out)
}

/// A disclosed header decoded into Go's `Header` and encoded again
/// (`json.Marshal`): the members its fields give, empty ones left out where
/// the field is `omitempty`, under their exact names.
fn go_header(raw: &Value) -> Result<Map<String, Value>, String> {
    const W: &str = "header";
    let Some(object) = raw.as_object() else {
        return Err("header: not a JSON object".into());
    };
    const NAMES: [&str; 20] = [
        "v",
        "book_id",
        "seq",
        "record_type",
        "epistemic_type",
        "committed_at",
        "event_time_claim",
        "payload_commitments",
        "field_commitments",
        "commit_alg",
        "retention_state",
        "links",
        "subject_ref",
        "principal_ref",
        "counterparty_ref",
        "correlation",
        "reproduction",
        "placement",
        "placed_records",
        "statement",
    ];
    let (mut v, mut seq) = (0i64, 0u64);
    let mut text: [String; 12] = Default::default(); // the string fields, by NAMES index below
    let str_at = |i: usize| -> usize {
        match i {
            1 => 0,
            3 => 1,
            4 => 2,
            5 => 3,
            6 => 4,
            9 => 5,
            10 => 6,
            12 => 7,
            13 => 8,
            14 => 9,
            _ => unreachable!(),
        }
    };
    let mut payloads: Option<Vec<String>> = None;
    let mut fields: Option<Map<String, Value>> = None;
    let mut links: Option<Vec<(String, String)>> = None;
    let mut correlation: Option<Map<String, Value>> = None;
    let mut reproduction: Option<String> = None;
    let mut placement: Option<[String; 3]> = None;
    let mut placed_records: i64 = 0;
    let mut statement: Option<Value> = None;
    for (at, member) in gojson::fields(object, &NAMES, true, W)? {
        match at {
            0 => gojson::int(member, &mut v, W)?,
            2 => gojson::uint(member, &mut seq, W)?,
            1 | 3 | 4 | 5 | 6 | 9 | 10 | 12 | 13 | 14 => {
                gojson::string(member, &mut text[str_at(at)], W)?
            }
            7 => gojson::strings(member, &mut payloads, W)?,
            8 => match member {
                Value::Null => fields = None,
                Value::Object(m) => {
                    let into = fields.get_or_insert_with(Map::new);
                    for (k, e) in m {
                        let mut s = String::new();
                        gojson::string(e, &mut s, W)?;
                        into.insert(k.clone(), Value::String(s));
                    }
                }
                _ => return Err("header: field_commitments is not an object".into()),
            },
            11 => match member {
                Value::Null => links = None,
                Value::Array(items) => {
                    let mut out = Vec::new();
                    for item in items {
                        let (mut t, mut target) = (String::new(), String::new());
                        if let Some(o) = gojson::object(item, W)? {
                            for (i, e) in gojson::fields(o, &["type", "target"], true, W)? {
                                gojson::string(e, if i == 0 { &mut t } else { &mut target }, W)?;
                            }
                        }
                        out.push((t, target));
                    }
                    links = Some(out);
                }
                _ => return Err("header: links is not an array".into()),
            },
            15 => match member {
                Value::Null => correlation = None,
                _ => {
                    let into = correlation.get_or_insert_with(Map::new);
                    if let Some(o) = gojson::object(member, W)? {
                        // Go's Correlation struct: the record header schema's
                        // three members, matched exactly (a member in another
                        // case would not re-encode as given).
                        for (k, e) in o {
                            let d: [u8; 32] = Sha256::digest(k.as_bytes()).into();
                            if !gojson::CORRELATION_NAMES.contains(&d) {
                                return Err(format!(
                                    "header: correlation member {k:?} is not one it has"
                                ));
                            }
                            let mut s = String::new();
                            gojson::string(e, &mut s, W)?;
                            into.insert(k.clone(), Value::String(s));
                        }
                    }
                }
            },
            16 => match member {
                Value::Null => reproduction = None,
                _ => {
                    let into = reproduction.get_or_insert_with(String::new);
                    if let Some(o) = gojson::object(member, W)? {
                        for (_, e) in gojson::fields(o, &["clock"], true, W)? {
                            gojson::string(e, into, W)?;
                        }
                    }
                }
            },
            17 => match member {
                Value::Null => placement = None,
                _ => {
                    let into = placement.get_or_insert_with(Default::default);
                    if let Some(o) = gojson::object(member, W)? {
                        for (i, e) in
                            gojson::fields(o, &["clock", "time_rung", "actual_commit_at"], true, W)?
                        {
                            gojson::string(e, &mut into[i], W)?;
                        }
                    }
                }
            },
            18 => gojson::int(member, &mut placed_records, W)?,
            _ => statement = Some(member.clone()),
        }
    }
    let mut out = Map::new();
    let put_str = |out: &mut Map<String, Value>, name: &str, value: &str, omitempty: bool| {
        if !(omitempty && value.is_empty()) {
            out.insert(name.to_string(), Value::String(value.to_string()));
        }
    };
    out.insert("v".into(), Value::from(v));
    put_str(&mut out, "book_id", &text[0], false);
    out.insert("seq".into(), Value::from(seq));
    put_str(&mut out, "record_type", &text[1], false);
    put_str(&mut out, "epistemic_type", &text[2], false);
    put_str(&mut out, "committed_at", &text[3], false);
    put_str(&mut out, "event_time_claim", &text[4], true);
    if let Some(p) = payloads.filter(|p| !p.is_empty()) {
        out.insert("payload_commitments".into(), Value::from(p));
    }
    if let Some(f) = fields.filter(|f| !f.is_empty()) {
        out.insert("field_commitments".into(), Value::Object(f));
    }
    put_str(&mut out, "commit_alg", &text[5], true);
    put_str(&mut out, "retention_state", &text[6], true);
    out.insert(
        "links".into(),
        match links {
            None => Value::Null,
            Some(l) => Value::Array(
                l.into_iter()
                    .map(|(t, target)| serde_json::json!({"type": t, "target": target}))
                    .collect(),
            ),
        },
    );
    put_str(&mut out, "subject_ref", &text[7], true);
    put_str(&mut out, "principal_ref", &text[8], true);
    put_str(&mut out, "counterparty_ref", &text[9], true);
    if let Some(c) = correlation {
        let kept = c
            .into_iter()
            .filter(|(_, v)| v.as_str() != Some(""))
            .collect();
        out.insert("correlation".into(), Value::Object(kept));
    }
    if let Some(clock) = reproduction {
        out.insert("reproduction".into(), serde_json::json!({"clock": clock}));
    }
    if let Some([clock, time_rung, actual_commit_at]) = placement {
        out.insert(
            "placement".into(),
            serde_json::json!({"clock": clock, "time_rung": time_rung, "actual_commit_at": actual_commit_at}),
        );
    }
    if placed_records != 0 {
        out.insert("placed_records".into(), Value::from(placed_records));
    }
    if let Some(s) = statement {
        out.insert("statement".into(), s);
    }
    Ok(out)
}

/// Go's `validateHeader` over a header [`go_header`] gave.
fn validate_header(h: &Map<String, Value>) -> Result<(), String> {
    let s = |name: &str| h.get(name).and_then(Value::as_str).unwrap_or("");
    let list = |name: &str| {
        h.get(name)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    if h.get("v").and_then(Value::as_i64) != Some(i64::from(crate::record::HEADER_VERSION)) {
        return Err("header version".into());
    }
    if s("book_id").is_empty()
        || h.get("seq").and_then(Value::as_u64) == Some(0)
        || s("record_type").is_empty()
        || s("committed_at").is_empty()
    {
        return Err("book_id, seq, record_type and committed_at are required".into());
    }
    let epistemic: Option<EpistemicType> =
        serde_json::from_value(Value::String(s("epistemic_type").into())).ok();
    let Some(epistemic) = epistemic else {
        return Err(format!(
            "epistemic_type {:?} is not registered",
            s("epistemic_type")
        ));
    };
    let fields = h.get("field_commitments").and_then(Value::as_object);
    let has_fields = fields.is_some_and(|f| !f.is_empty());
    if (!list("payload_commitments").is_empty() || has_fields)
        && !matches!(
            s("retention_state"),
            "AVAILABLE" | "PARTIAL" | "WITHHELD" | "DELETED" | "LEGAL_HOLD"
        )
    {
        return Err(
            "retention_state is required with payload_commitments or field_commitments".into(),
        );
    }
    if has_fields != !s("commit_alg").is_empty() {
        return Err("commit_alg is present exactly when field_commitments are".into());
    }
    if !s("commit_alg").is_empty() && s("commit_alg") != COMMIT_ALG_NONCE256 {
        return Err(format!(
            "commit_alg {:?} is not {COMMIT_ALG_NONCE256}",
            s("commit_alg")
        ));
    }
    for (name, digest) in fields.into_iter().flatten() {
        let name_ok = {
            let b = name.as_bytes();
            !b.is_empty()
                && b.len() <= 56
                && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
                && b.iter()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_'))
        };
        if !name_ok || !digest.as_str().is_some_and(is_digest) {
            return Err(format!(
                "field commitment {name:?} is not a field name with a lowercase SHA-256 digest"
            ));
        }
    }
    if let Some(d) = list("payload_commitments")
        .iter()
        .find(|d| !d.as_str().is_some_and(is_digest))
    {
        return Err(format!(
            "payload commitment {d} is not a lowercase SHA-256 digest"
        ));
    }
    if let Some(clock) = h
        .get("reproduction")
        .and_then(|r| r.get("clock"))
        .and_then(Value::as_str)
    {
        if clock != REPRODUCTION_CLOCK_CALLER {
            return Err(format!(
                "reproduction clock {clock:?} is not {REPRODUCTION_CLOCK_CALLER:?}"
            ));
        }
    }
    let placed = h.get("placement").and_then(Value::as_object);
    if let Some(p) = placed {
        if h.contains_key("reproduction") {
            return Err("a record is placed or reproduced, not both".into());
        }
        let ps = |name: &str| {
            p.get(name)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        crate::record::check_placement(
            s("committed_at"),
            &crate::record::Placement {
                clock: ps("clock"),
                time_rung: ps("time_rung"),
                actual_commit_at: ps("actual_commit_at"),
            },
        )?;
    }
    crate::record::check_placed_records(
        h.get("placed_records").and_then(Value::as_i64).unwrap_or(0),
        s("record_type"),
        placed.is_some(),
        h.get("seq").and_then(Value::as_u64).unwrap_or(0),
    )?;
    let Some(links) = h.get("links").and_then(Value::as_array) else {
        return Err("links must be present, possibly empty".into());
    };
    for link in links {
        let t = link.get("type").and_then(Value::as_str).unwrap_or("");
        let target = link.get("target").and_then(Value::as_str).unwrap_or("");
        let Some(t) = LinkType::ALL.iter().find(|l| l.as_str() == t) else {
            return Err(format!("link type {t:?} is not registered"));
        };
        if !is_digest(target) {
            return Err(format!("link target {target:?} is not a record id"));
        }
        if *t == LinkType::Adjudicates && epistemic != EpistemicType::Adjudication {
            return Err(
                "a record carrying an adjudicates link must have epistemic_type adjudication"
                    .into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// evidencebook#1224: a bundle has its own limit, larger than a reply's 8 MiB.
    #[test]
    fn a_bundle_is_held_to_its_own_limit() {
        assert_eq!(MAX_BUNDLE_BYTES, 64 << 20);
        let over = vec![b' '; MAX_BUNDLE_BYTES + 1];
        assert!(verify_bundle(&over)
            .unwrap_err()
            .0
            .contains("limit: bundle bytes"));
        let between = vec![b' '; (8 << 20) + 1];
        assert!(!verify_bundle(&between)
            .unwrap_err()
            .0
            .contains("limit: bundle bytes"));
    }

    /// evidencebook#1224: a bundle of many scalars or empty objects is refused before it is decoded.
    #[test]
    fn a_wide_bundle_is_refused_before_it_is_decoded() {
        let scalars = format!("[{}0]", "0,".repeat(MAX_BUNDLE_VALUES));
        assert!(verify_bundle(scalars.as_bytes())
            .unwrap_err()
            .0
            .contains("limit: bundle values"));
        let objects = format!("[{}{{}}]", "{},".repeat(MAX_BUNDLE_VALUES / 2));
        assert!(verify_bundle(objects.as_bytes())
            .unwrap_err()
            .0
            .contains("limit: bundle values"));
        // Brackets and commas inside a string, an escaped quote included, are not values.
        assert!(!values_over(br#"["[,{,],,,,,,,,,,,"]"#, 3));
        assert!(!values_over(br#"["a\",,,,,,,,,,b"]"#, 3));
        assert!(!values_over(b"[0,0,0]", 3));
        assert!(values_over(b"[0,0,0,0]", 3));
    }

    #[test]
    fn strict_headers_as_go_reads_them() {
        let good = json!({"v":1,"book_id":"b","seq":1,"record_type":"t","epistemic_type":"observed_event","committed_at":"2026-01-01T00:00:00Z","links":[],"statement":null});
        assert!(strict_header(&good).is_ok());
        let with = |k: &str, v: Value| {
            let mut h = good.clone();
            h.as_object_mut().unwrap().insert(k.into(), v);
            strict_header(&h)
        };
        assert!(
            with("subject_ref", json!("")).is_err(),
            "an empty omitempty member does not re-encode"
        );
        assert!(
            with("SEQ", json!(1)).is_err(),
            "a member in another case does not re-encode"
        );
        assert!(with("extra", json!(1)).is_err());
        assert!(with("links", Value::Null).is_err(), "links are required");
        assert!(
            with("correlation", json!({})).is_ok(),
            "an empty correlation re-encodes as {{}}"
        );
        assert!(with("correlation", Value::Null).is_err());
        assert!(with("epistemic_type", json!("guess")).is_err());
        assert!(with("payload_commitments", json!(["a"])).is_err());
        assert!(with("v", json!(2)).is_err());
    }

    /// The shared header vectors (`testdata/placement/headers.json`, which Go
    /// and Python read as well): the valid headers re-encode as given, the
    /// others are refused.
    #[test]
    fn placement_header_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../go/store/testdata/placement/headers.json"
        );
        let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let got = strict_header(&case["header"]);
            if case["valid"].as_bool().unwrap() {
                assert!(got.is_ok(), "{name}: {got:?}");
            } else {
                assert!(got.is_err(), "{name}: accepted");
            }
        }
    }

    #[test]
    fn folds_keys_as_go_does() {
        assert_eq!(fold_key("Abc"), fold_key("aBC"));
        // The Kelvin sign and the long s fold with k and s; dotless i does not
        // fold with i in Go.
        assert_eq!(fold_key("\u{212A}"), fold_key("k"));
        assert_eq!(fold_key("\u{17F}"), fold_key("S"));
        assert_ne!(fold_key("\u{131}"), fold_key("i"));
        assert!(reject_folded_keys(&json!({"a": {"x": 1, "X": 2}}), "$").is_err());
        assert!(reject_folded_keys(&json!({"a": [{"\u{17F}": 1, "s": 2}]}), "$").is_err());
        assert!(reject_folded_keys(&json!({"a": 1, "b": 2}), "$").is_ok());
    }

    #[test]
    fn base64url_as_go_decodes_it() {
        assert_eq!(raw_url_base64("aGk"), Some(b"hi".to_vec()));
        assert_eq!(raw_url_base64("aGk="), None);
        assert_eq!(raw_url_base64("a"), None);
        assert_eq!(raw_url_base64("-_8"), Some(vec![0xfb, 0xff]));
    }
}
