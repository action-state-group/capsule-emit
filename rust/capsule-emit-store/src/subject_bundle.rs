//! Verifying a subject bundle, the derivation `subject_bundle/0` (Go
//! `VerifySubjectBundle`, `subject_bundle.go`; evidencebook#116 design note
//! section 4). A holder builds one in Go; this module checks either form.
//!
//! The **full** form is an Evidence Bundle with an `evidencebook/subject`
//! extension naming the subject's root, members and close and the level its
//! completeness is checked at: `holder_commitment` (the `subject_id` index's
//! key range proof under an index root a disclosed `index_root` record
//! commits) or `log_prefix` (every record from seq 1 to the anchor disclosed,
//! so the members are checked against the log). The **projection** carries
//! the root and the visible members as declared header fields only, its
//! completeness the holder's assertion.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::bundle::{verify_bundle, PeerRecord, VerifiedBundle};
use crate::disclosure::WithheldItem;
use crate::gojson;
use crate::index::{verify_key_range, IndexRoot, KeyRangeProof, LeafProof};
use crate::record::{record_types, LinkType};
use crate::subject::{
    links_to, Subject, SubjectCloseStatement, SubjectRootStatement, MEMBERSHIP_LOG,
    RECORD_TYPE_SUBJECT_CLOSE, RECORD_TYPE_SUBJECT_ROOT, SUBJECT_ID_INDEX_NAME,
};

/// The subject bundle derivation (Go `DerivationSubjectBundle`).
pub const DERIVATION_SUBJECT_BUNDLE: &str = "subject_bundle/0";
/// The bundle extension of a full subject bundle (Go `ExtensionSubject`).
pub const EXTENSION_SUBJECT: &str = "evidencebook/subject";
/// The full form (Go `SubjectBundleFull`).
pub const SUBJECT_BUNDLE_FULL: &str = "full";
/// The projection (Go `SubjectBundleProjection`).
pub const SUBJECT_BUNDLE_PROJECTION: &str = "projection";
/// The members are what the holder's `subject_id` index commits (Go
/// `SubjectLevelHolderCommitment`).
pub const SUBJECT_LEVEL_HOLDER_COMMITMENT: &str = "holder_commitment";
/// A per-subject book's members are its log prefix up to the anchor (Go
/// `SubjectLevelLogPrefix`).
pub const SUBJECT_LEVEL_LOG_PREFIX: &str = "log_prefix";
/// A projection's members are the holder's word (Go
/// `SubjectLevelHolderAssertion`).
pub const SUBJECT_LEVEL_HOLDER_ASSERTION: &str = "holder_assertion";

/// A subject bundle a relying party may not rely on (Go `ErrInvalid`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid: {0}")]
pub struct SubjectBundleError(pub String);

fn invalid<T>(message: impl Into<String>) -> Result<T, SubjectBundleError> {
    Err(SubjectBundleError(message.into()))
}

/// A key range proof bound to what the holder committed (Go
/// `KeyRangeAnswer`): the index root it verifies under, the `index_root`
/// record that committed it, the checkpoint the holder anchored it to, and
/// the proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectKeyRange {
    pub root: IndexRoot,
    pub root_record_id: String,
    pub anchor: Map<String, Value>,
    pub proof: KeyRangeProof,
}

/// The `evidencebook/subject` extension of a full subject bundle (Go
/// `SubjectExtension`), as Go decodes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectExtension {
    pub derivation: String,
    pub form: String,
    pub subject: SubjectRootStatement,
    pub root: String,
    pub members: Option<Vec<String>>,
    pub close: String,
    pub closed: bool,
    pub level: String,
    pub key_range: Option<SubjectKeyRange>,
    pub closure_depth: i64,
    pub held_by_digest: Option<Vec<String>>,
}

/// What a relying party learns from a subject bundle (Go `VerifiedSubject`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VerifiedSubject {
    pub form: String,
    pub level: String,
    pub subject: SubjectRootStatement,
    /// The root's, members' and close's record ids, in log order; a
    /// projection carries none, only `member_count`.
    pub root: String,
    pub members: Vec<String>,
    pub member_count: usize,
    pub close: String,
    pub closed: bool,
    /// The payloads of the full form's disclosed records it does not carry,
    /// by digest (`field` is the payload commitment).
    pub withheld: Vec<WithheldItem>,
    pub held_by_digest: Vec<String>,
    /// The full form's verified Evidence Bundle.
    pub bundle: Option<VerifiedBundle>,
}

const W: &str = "evidencebook/subject extension";

fn decode_index_root(v: &Value, into: &mut IndexRoot) -> Result<(), String> {
    if let Some(o) = gojson::object(v, W)? {
        for (at, e) in gojson::fields(o, &["index", "root", "size"], true, W)? {
            match at {
                0 => gojson::string(e, &mut into.index, W)?,
                1 => gojson::string(e, &mut into.root, W)?,
                _ => gojson::uint(e, &mut into.size, W)?,
            }
        }
    }
    Ok(())
}

fn decode_leaf(v: &Value, into: &mut LeafProof) -> Result<(), String> {
    if let Some(o) = gojson::object(v, W)? {
        for (at, e) in gojson::fields(o, &["key", "record_id", "index", "path"], true, W)? {
            match at {
                0 => gojson::string(e, &mut into.key, W)?,
                1 => gojson::string(e, &mut into.record_id, W)?,
                2 => gojson::uint(e, &mut into.index, W)?,
                _ => {
                    let mut path = None;
                    gojson::strings(e, &mut path, W)?;
                    into.path = path.unwrap_or_default();
                }
            }
        }
    }
    Ok(())
}

fn decode_leaf_ptr(v: &Value, into: &mut Option<LeafProof>) -> Result<(), String> {
    if v.is_null() {
        *into = None;
        return Ok(());
    }
    decode_leaf(v, into.get_or_insert_with(LeafProof::default))
}

fn decode_proof(v: &Value, into: &mut KeyRangeProof) -> Result<(), String> {
    let Some(o) = gojson::object(v, W)? else {
        return Ok(());
    };
    for (at, e) in gojson::fields(
        o,
        &["lo", "hi", "first", "matches", "left", "right"],
        true,
        W,
    )? {
        match at {
            0 => gojson::string(e, &mut into.lo, W)?,
            1 => gojson::string(e, &mut into.hi, W)?,
            2 => gojson::uint(e, &mut into.first, W)?,
            3 => match e {
                Value::Null => into.matches = Vec::new(),
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        let mut leaf = LeafProof::default();
                        decode_leaf(item, &mut leaf)?;
                        out.push(leaf);
                    }
                    into.matches = out;
                }
                _ => return Err(format!("{W}: matches is not an array")),
            },
            4 => decode_leaf_ptr(e, &mut into.left)?,
            _ => decode_leaf_ptr(e, &mut into.right)?,
        }
    }
    Ok(())
}

/// Go's `Checkpoint`, decoded only to be refused as Go refuses it: its
/// members, types, an RFC 3339 `issued_at` and a base64 `statement`.
fn decode_anchor(v: &Value, into: &mut Map<String, Value>) -> Result<(), String> {
    let Some(o) = gojson::object(v, W)? else {
        return Ok(());
    };
    const NAMES: [&str; 9] = [
        "kind",
        "log_id",
        "id",
        "entries",
        "root",
        "tree_size",
        "key_id",
        "issued_at",
        "statement",
    ];
    for (at, e) in gojson::fields(o, &NAMES, true, W)? {
        match at {
            3 | 5 => {
                let mut n = 0u64;
                gojson::uint(e, &mut n, W)?;
            }
            7 => {
                let mut t = String::new();
                gojson::time(e, &mut t, W)?;
            }
            8 => {
                let mut b = None;
                gojson::bytes(e, &mut b, W)?;
            }
            _ => {
                let mut s = String::new();
                gojson::string(e, &mut s, W)?;
            }
        }
        into.insert(NAMES[at].to_string(), e.clone());
    }
    Ok(())
}

fn decode_key_range(v: &Value, into: &mut SubjectKeyRange) -> Result<(), String> {
    let Some(o) = gojson::object(v, W)? else {
        return Ok(());
    };
    for (at, e) in gojson::fields(o, &["root", "root_record_id", "anchor", "proof"], true, W)? {
        match at {
            0 => decode_index_root(e, &mut into.root)?,
            1 => gojson::string(e, &mut into.root_record_id, W)?,
            2 => decode_anchor(e, &mut into.anchor)?,
            _ => decode_proof(e, &mut into.proof)?,
        }
    }
    Ok(())
}

impl SubjectExtension {
    /// Decodes the extension as Go's `decodeStrict` does, from its JCS (so
    /// members are read in that order).
    pub fn read(raw: &[u8]) -> Result<Self, SubjectBundleError> {
        let value: Value =
            serde_json::from_slice(raw).map_err(|e| SubjectBundleError(format!("{W}: {e}")))?;
        let mut ext = Self::default();
        let decode = |ext: &mut Self| -> Result<(), String> {
            let Some(o) = gojson::object(&value, W)? else {
                return Ok(());
            };
            const NAMES: [&str; 11] = [
                "derivation",
                "form",
                "subject",
                "root",
                "members",
                "close",
                "closed",
                "level",
                "key_range",
                "closure_depth",
                "held_by_digest",
            ];
            for (at, e) in gojson::fields(o, &NAMES, true, W)? {
                match at {
                    0 => gojson::string(e, &mut ext.derivation, W)?,
                    1 => gojson::string(e, &mut ext.form, W)?,
                    2 => {
                        if let Some(s) = gojson::object(e, W)? {
                            for (i, m) in gojson::fields(
                                s,
                                &["subject_kind", "subject_id", "membership"],
                                true,
                                W,
                            )? {
                                let into = match i {
                                    0 => &mut ext.subject.subject_kind,
                                    1 => &mut ext.subject.subject_id,
                                    _ => &mut ext.subject.membership,
                                };
                                gojson::string(m, into, W)?;
                            }
                        }
                    }
                    3 => gojson::string(e, &mut ext.root, W)?,
                    4 => gojson::strings(e, &mut ext.members, W)?,
                    5 => gojson::string(e, &mut ext.close, W)?,
                    6 => gojson::boolean(e, &mut ext.closed, W)?,
                    7 => gojson::string(e, &mut ext.level, W)?,
                    8 => {
                        if e.is_null() {
                            ext.key_range = None;
                        } else {
                            decode_key_range(
                                e,
                                ext.key_range.get_or_insert_with(SubjectKeyRange::default),
                            )?;
                        }
                    }
                    9 => gojson::int(e, &mut ext.closure_depth, W)?,
                    _ => gojson::strings(e, &mut ext.held_by_digest, W)?,
                }
            }
            Ok(())
        };
        decode(&mut ext).map_err(SubjectBundleError)?;
        Ok(ext)
    }
}

fn header_of(r: &PeerRecord) -> Option<&Map<String, Value>> {
    r.header.as_ref().filter(|_| r.header_verified)
}

fn str_of<'a>(h: &'a Map<String, Value>, name: &str) -> &'a str {
    h.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The statement of an `index_root` record (Go `committedIndexRoot`, read
/// with `decodeStrict`: exact names, any other member refused).
struct CommittedIndexRoot {
    root: IndexRoot,
    as_of_seq: u64,
}

fn read_index_root(h: &Map<String, Value>) -> Option<CommittedIndexRoot> {
    if str_of(h, "record_type") != record_types::INDEX_ROOT {
        return None;
    }
    let statement = h.get("statement")?;
    let mut out = CommittedIndexRoot {
        root: IndexRoot::default(),
        as_of_seq: 0,
    };
    let o = gojson::object(statement, "index_root").ok()?;
    if let Some(o) = o {
        for (at, e) in gojson::fields(
            o,
            &["index", "root", "size", "as_of_seq"],
            true,
            "index_root",
        )
        .ok()?
        {
            match at {
                0 => gojson::string(e, &mut out.root.index, "index_root").ok()?,
                1 => gojson::string(e, &mut out.root.root, "index_root").ok()?,
                2 => gojson::uint(e, &mut out.root.size, "index_root").ok()?,
                _ => gojson::uint(e, &mut out.as_of_seq, "index_root").ok()?,
            }
        }
    }
    Some(out)
}

/// Checks a subject bundle of either form (Go `VerifySubjectBundle`). A full
/// form must verify as an Evidence Bundle with every claim passed under an
/// authenticated anchor, and its subject extension must agree with the
/// records it carries: the root, each member (it cites the root and carries
/// the id, or for a log subject is any record after the root but the
/// holder's bookkeeping), the close's count and last member, no member after
/// the close, and the members' outward citations the bundle does not carry
/// listed in `held_by_digest`. At `holder_commitment` the `subject_id`
/// index's key range proof must list exactly the root, the members and the
/// close under an index root the bundle's `index_root` record commits, with
/// only index roots after it to the anchor. At `log_prefix` the bundle must
/// disclose every record from seq 1 to its anchor, and the members must be
/// exactly the records of the prefix the membership names. A projection is
/// checked for its shape only: its completeness is the holder's assertion.
pub fn verify_subject_bundle(data: &[u8]) -> Result<VerifiedSubject, SubjectBundleError> {
    if let Ok(Value::Object(probe)) = serde_json::from_str::<Value>(&gojson::v1_text(data)) {
        // Go's json.Unmarshal into {form, derivation}: names in any case,
        // other members ignored, either member of another type an error.
        let (mut form, mut derivation) = (String::new(), String::new());
        let probed =
            gojson::fields(&probe, &["form", "derivation"], false, "probe").and_then(|fs| {
                fs.into_iter().try_for_each(|(at, e)| {
                    gojson::string(
                        e,
                        if at == 0 { &mut form } else { &mut derivation },
                        "probe",
                    )
                })
            });
        if probed.is_ok()
            && derivation == DERIVATION_SUBJECT_BUNDLE
            && form == SUBJECT_BUNDLE_PROJECTION
        {
            // The projection itself is read with decodeStrict, from its text.
            let Ok(Value::Object(p)) = gojson::strict_text(data) else {
                return invalid("subject bundle projection: not strict JSON");
            };
            return verify_projection(&p);
        }
    }
    let verified = verify_bundle(data).map_err(|e| SubjectBundleError(e.0))?;
    verified
        .fully_verified()
        .map_err(|e| SubjectBundleError(e.0))?;
    if !verified.anchor_authenticated {
        return invalid("a subject bundle's anchor is not authenticated");
    }
    let Some(raw) = verified.extensions.get(EXTENSION_SUBJECT) else {
        return invalid(format!(
            "the bundle carries no {EXTENSION_SUBJECT} extension"
        ));
    };
    let ext = SubjectExtension::read(raw)?;
    if ext.derivation != DERIVATION_SUBJECT_BUNDLE || ext.form != SUBJECT_BUNDLE_FULL {
        return invalid(format!(
            "the {EXTENSION_SUBJECT} extension is not a full {DERIVATION_SUBJECT_BUNDLE}"
        ));
    }
    ext.subject
        .validate()
        .map_err(|e| SubjectBundleError(e.0))?;
    let mut by_id: BTreeMap<&str, &PeerRecord> = BTreeMap::new();
    for r in &verified.records {
        by_id.insert(r.record_id.as_str(), r);
    }
    let disclosed =
        |id: &str, what: &str| -> Result<(&PeerRecord, &Map<String, Value>), SubjectBundleError> {
            match by_id.get(id) {
                Some(r) if verified.covers(r.seq) => match header_of(r) {
                    Some(h) => Ok((r, h)),
                    None => invalid(format!(
                    "the subject's {what} {id} is not a disclosed, covered record of the bundle"
                )),
                },
                _ => invalid(format!(
                    "the subject's {what} {id} is not a disclosed, covered record of the bundle"
                )),
            }
        };
    let (root, root_header) = disclosed(&ext.root, "root")?;
    let stated = SubjectRootStatement::read(root_header.get("statement"));
    match stated {
        Ok(s)
            if str_of(root_header, "record_type") == RECORD_TYPE_SUBJECT_ROOT
                && s == ext.subject => {}
        _ => {
            return invalid(format!(
                "record {} is not the subject_root the extension names",
                ext.root
            ))
        }
    }
    let stated = ext.subject.clone();
    let subject = Subject {
        root: root.record_id.clone(),
        root_seq: root.seq,
        statement: stated.clone(),
        close: None,
    };
    let members: Vec<String> = ext.members.clone().unwrap_or_default();
    let mut out = VerifiedSubject {
        form: SUBJECT_BUNDLE_FULL.into(),
        level: ext.level.clone(),
        subject: stated.clone(),
        root: ext.root.clone(),
        members: members.clone(),
        member_count: members.len(),
        close: ext.close.clone(),
        closed: ext.closed,
        held_by_digest: ext.held_by_digest.clone().unwrap_or_default(),
        ..Default::default()
    };
    let mut last = root.seq;
    for id in &members {
        let (m, h) = disclosed(id, "member")?;
        if m.seq <= last || !subject.is_member(h) {
            return invalid(format!("record {id} is not the subject's next member"));
        }
        last = m.seq;
    }
    for r in &verified.records {
        let Some(h) = header_of(r) else { continue };
        for digest in h
            .get("payload_commitments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let digest = digest.as_str().unwrap_or("");
            if !verified.payloads.contains_key(digest) {
                out.withheld.push(WithheldItem {
                    record_id: r.record_id.clone(),
                    field: digest.into(),
                    digest: digest.into(),
                });
            }
        }
    }
    let mut listed: Vec<String> = std::iter::once(ext.root.clone())
        .chain(members.iter().cloned())
        .collect();
    if ext.closed != !ext.close.is_empty() {
        return invalid("the extension's closed and close disagree");
    }
    if !ext.close.is_empty() {
        let (c, h) = disclosed(&ext.close, "close")?;
        let want = SubjectCloseStatement {
            members: members.len() as u64,
            last: members.last().cloned().unwrap_or_default(),
        };
        let count = SubjectCloseStatement::read(h.get("statement"));
        if str_of(h, "record_type") != RECORD_TYPE_SUBJECT_CLOSE
            || links_to(h, LinkType::Closes) != [ext.root.as_str()]
            || count.ok() != Some(want)
            || c.seq <= last
        {
            return invalid(format!(
                "record {} is not a close of the subject counting its {} members",
                ext.close,
                members.len()
            ));
        }
        listed.push(ext.close.clone());
    }
    verify_held_by_digest(&ext, &members, &by_id)?;
    match ext.level.as_str() {
        SUBJECT_LEVEL_HOLDER_COMMITMENT => {
            verify_key_range_level(&ext, &listed, &disclosed, &verified)?
        }
        SUBJECT_LEVEL_LOG_PREFIX => {
            if stated.membership != MEMBERSHIP_LOG {
                verify_key_range_level(&ext, &listed, &disclosed, &verified)?;
            }
            if verified.interval_first != 1
                || verified.records.len() as u64 != verified.interval_last
            {
                return invalid(format!(
                    "a log-prefix subject bundle carries every record from seq 1, not {} records of {} to {}",
                    verified.records.len(),
                    verified.interval_first,
                    verified.interval_last
                ));
            }
            if stated.membership == MEMBERSHIP_LOG && root.seq != 1 {
                return invalid(format!(
                    "a log subject_root is its book's first record, not seq {}",
                    root.seq
                ));
            }
            let mut found = Vec::new();
            for r in &verified.records {
                let Some(h) = header_of(r) else {
                    return invalid(format!(
                        "record {} of the log prefix is not disclosed, so its kind is unknown",
                        r.record_id
                    ));
                };
                if stated.membership == MEMBERSHIP_LOG
                    && str_of(h, "record_type") == RECORD_TYPE_SUBJECT_ROOT
                    && r.record_id != ext.root
                {
                    return invalid(format!(
                        "a per-subject book roots one subject; the prefix holds root {} too",
                        r.record_id
                    ));
                }
                if r.seq > root.seq && subject.is_member(h) {
                    found.push(r.record_id.clone());
                }
                if str_of(h, "record_type") == RECORD_TYPE_SUBJECT_CLOSE
                    && links_to(h, LinkType::Closes).contains(&ext.root.as_str())
                    && r.record_id != ext.close
                {
                    return invalid(format!(
                        "the log prefix holds close {} the extension does not name",
                        r.record_id
                    ));
                }
            }
            if found != members {
                return invalid(format!(
                    "the log prefix holds {} members; the extension lists {}",
                    found.len(),
                    members.len()
                ));
            }
        }
        level => return invalid(format!("subject bundle level {level:?}")),
    }
    out.bundle = Some(verified.clone());
    Ok(out)
}

/// The full form's lookup of a disclosed, covered record by id, with what
/// the record is to the subject for the refusal's text.
type Disclosed<'a> =
    dyn Fn(&str, &str) -> Result<(&'a PeerRecord, &'a Map<String, Value>), SubjectBundleError> + 'a;

/// A projection as Go's `decodeStrict` reads it into `SubjectProjection`:
/// its completeness, subject kind and id, root and members.
struct Projection {
    completeness: String,
    kind: String,
    id: String,
    root: Option<Map<String, Value>>,
    members: Option<Vec<Option<Map<String, Value>>>>,
}

/// Go's `sameSet`: the same members, as sets.
fn same_set(a: &[String], b: &[String]) -> bool {
    a.iter().collect::<BTreeSet<_>>() == b.iter().collect::<BTreeSet<_>>()
}

/// Go's `verifySubjectKeyRange`: the proof lists exactly the listed records
/// under the subject id, its index root is the one a disclosed, covered
/// `index_root` record commits, and every record after that root's
/// `as_of_seq`, to the anchor, is a disclosed index root committed with it.
fn verify_key_range_level<'a>(
    ext: &SubjectExtension,
    listed: &[String],
    disclosed: &Disclosed<'a>,
    verified: &VerifiedBundle,
) -> Result<(), SubjectBundleError> {
    let Some(kr) = ext
        .key_range
        .as_ref()
        .filter(|kr| kr.root.index == SUBJECT_ID_INDEX_NAME)
    else {
        return invalid(format!(
            "a field subject's bundle carries the {SUBJECT_ID_INDEX_NAME} index's key range proof"
        ));
    };
    let id = &ext.subject.subject_id;
    let ids = verify_key_range(&kr.root, id, id, &kr.proof).map_err(|e| SubjectBundleError(e.0))?;
    if ids.len() != listed.len() || !same_set(&ids, listed) {
        return invalid(format!(
            "the key range proves {} records for {id:?}; the extension lists {}",
            ids.len(),
            listed.len()
        ));
    }
    let (r, h) = disclosed(&kr.root_record_id, "index root")?;
    match read_index_root(h) {
        Some(c) if c.root == kr.root && c.as_of_seq < r.seq => {
            let mut tail = 0u64;
            for t in &verified.records {
                if t.seq <= c.as_of_seq {
                    continue;
                }
                tail += 1;
                let th =
                    header_of(t).filter(|th| str_of(th, "record_type") == record_types::INDEX_ROOT);
                let Some(th) = th else {
                    return invalid(format!("record {} follows the key range proof's index root and is not a disclosed index root", t.record_id));
                };
                match read_index_root(th) {
                    Some(other) if !(other.root.index == SUBJECT_ID_INDEX_NAME && t.record_id != kr.root_record_id) => {}
                    _ => return invalid(format!("record {} commits a newer {SUBJECT_ID_INDEX_NAME} index root than the proof's", t.record_id)),
                }
            }
            if verified.interval_last < c.as_of_seq || tail != verified.interval_last - c.as_of_seq
            {
                return invalid(
                    "the bundle does not carry every record after the key range proof's index root",
                );
            }
            Ok(())
        }
        _ => invalid(format!(
            "record {} does not commit the key range proof's index root",
            kr.root_record_id
        )),
    }
}

/// Go's `verifyHeldByDigest`: the members' outward closure, walked over the
/// bundle's disclosed records, reaches exactly `held_by_digest` among the
/// records the bundle does not carry.
fn verify_held_by_digest(
    ext: &SubjectExtension,
    members: &[String],
    by_id: &BTreeMap<&str, &PeerRecord>,
) -> Result<(), SubjectBundleError> {
    if ext.closure_depth < 1 {
        return invalid("a subject bundle's closure depth is at least 1");
    }
    let mut foreign: BTreeSet<String> = BTreeSet::new();
    for m in members {
        let mut seen: BTreeSet<String> = BTreeSet::from([m.clone()]);
        let mut frontier = vec![m.clone()];
        let mut hop = 0i64;
        // The depth is the bundle's word; the walk ends when no new record
        // is reached.
        while hop < ext.closure_depth && !frontier.is_empty() {
            let mut next = Vec::new();
            for id in &frontier {
                let links = by_id
                    .get(id.as_str())
                    .and_then(|r| r.header.as_ref())
                    .and_then(|h| h.get("links"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for link in links {
                    let target = link
                        .get("target")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    match by_id.get(target.as_str()) {
                        None => {
                            foreign.insert(target);
                        }
                        Some(t) if header_of(t).is_none() => {
                            return invalid(format!(
                                "record {target} of member {m}'s closure is not disclosed"
                            ));
                        }
                        Some(_) => {
                            if seen.insert(target.clone()) {
                                next.push(target);
                            }
                        }
                    }
                }
            }
            frontier = next;
            hop += 1;
        }
    }
    let derived: Vec<String> = foreign.into_iter().collect();
    let held = ext.held_by_digest.clone().unwrap_or_default();
    if derived != held {
        return invalid(format!(
            "the members' closure reaches {} records the bundle does not carry; held_by_digest lists {}",
            derived.len(),
            held.len()
        ));
    }
    Ok(())
}

/// Go's `verifySubjectProjection`: the projection's shape, decoded strictly;
/// what it states of its members is the holder's assertion.
fn verify_projection(p: &Map<String, Value>) -> Result<VerifiedSubject, SubjectBundleError> {
    const P: &str = "subject bundle projection";
    let decode = || -> Result<Projection, String> {
        let (mut completeness, mut kind, mut id, mut scratch) =
            (String::new(), String::new(), String::new(), String::new());
        let mut root: Option<Map<String, Value>> = None;
        let mut members: Option<Vec<Option<Map<String, Value>>>> = None;
        const NAMES: [&str; 8] = [
            "derivation",
            "form",
            "definition",
            "subject_kind",
            "subject_id",
            "completeness",
            "root",
            "members",
        ];
        for (at, e) in gojson::fields(p, &NAMES, true, P)? {
            match at {
                0..=2 => gojson::string(e, &mut scratch, P)?,
                3 => gojson::string(e, &mut kind, P)?,
                4 => gojson::string(e, &mut id, P)?,
                5 => gojson::string(e, &mut completeness, P)?,
                6 => match e {
                    Value::Null => root = None,
                    Value::Object(o) => root.get_or_insert_with(Map::new).extend(o.clone()),
                    _ => return Err(format!("{P}: root is not an object")),
                },
                _ => match e {
                    Value::Null => members = None,
                    Value::Array(items) => {
                        let mut out = Vec::new();
                        for item in items {
                            out.push(match item {
                                Value::Null => None,
                                Value::Object(o) => Some(o.clone()),
                                _ => return Err(format!("{P}: a member is not an object")),
                            });
                        }
                        members = Some(out);
                    }
                    _ => return Err(format!("{P}: members is not an array")),
                },
            }
        }
        Ok(Projection {
            completeness,
            kind,
            id,
            root,
            members,
        })
    };
    let Projection {
        completeness,
        kind,
        id,
        root,
        members,
    } = decode().map_err(SubjectBundleError)?;
    let (Some(root), Some(members)) = (root, members) else {
        return invalid("a subject bundle projection names its subject, its root and its members, as the holder's assertion");
    };
    if completeness != SUBJECT_LEVEL_HOLDER_ASSERTION || id.is_empty() {
        return invalid("a subject bundle projection names its subject, its root and its members, as the holder's assertion");
    }
    if root.contains_key("seq") || members.iter().flatten().any(|m| m.contains_key("seq")) {
        return invalid("a subject bundle projection carries no position");
    }
    Ok(VerifiedSubject {
        form: SUBJECT_BUNDLE_PROJECTION.into(),
        level: SUBJECT_LEVEL_HOLDER_ASSERTION.into(),
        subject: SubjectRootStatement {
            subject_kind: kind,
            subject_id: id,
            membership: String::new(),
        },
        member_count: members.len(),
        ..Default::default()
    })
}

/// The subject ids each record of a verified bundle is a member of (Go
/// `SubjectsOfRecord` over `VerifiedBundle.Records`), for the records of at
/// least one.
pub fn subjects_of_bundle(bundle: &VerifiedBundle) -> BTreeMap<String, Vec<String>> {
    let headers: Vec<crate::subject::PeerHeader<'_>> = bundle
        .records
        .iter()
        .map(|r| crate::subject::PeerHeader {
            record_id: &r.record_id,
            header: header_of(r),
        })
        .collect();
    let mut out = BTreeMap::new();
    for r in &bundle.records {
        let ids = crate::subject::subjects_of_record(&headers, &r.record_id);
        if !ids.is_empty() {
            out.insert(r.record_id.clone(), ids);
        }
    }
    out
}
