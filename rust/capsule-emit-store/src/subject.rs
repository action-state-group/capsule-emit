//! The subject convention v0 (Go `subject.go`; evidencebook#116, design note
//! section 4; ruling D-28: a new record kind roots the subject, and the
//! profile's shared identifier is canonical).
//!
//! A `subject_root` record declares a subject: its kind, its shared id and
//! how its members are found. The kinds, ids and the header member a field
//! membership points at are the calling profile's. Members are the records
//! the root's membership
//! names. A `subject_close` record, when the subject kind has one, ends it:
//! it counts the members and names the last, and a book refuses a member
//! sealed after it. A subject may stay open for good.
//!
//! This module holds the rules every reader and writer shares, over a record
//! header as its JSON object: the statements, the membership rule, the
//! admission check a book applies to each record ([`Subjects::check`]), the
//! `subject_id` index's key ([`Subjects::key_of`]), the correlation
//! identifiers a record carries ([`correlation_ids`]) and the reader of a
//! verified bundle's record ([`subjects_of_record`]). The shelf's book applies them
//! when it writes ([`crate::shelf::ShelfBook::seal_subject_root`]), and
//! [`crate::subject_bundle`] verifies a subject bundle with them.

use serde_json::{Map, Value};

use crate::gojson;
use crate::record::{record_types, LinkType};

/// The record type of a subject's root (Go `RecordTypeSubjectRoot`).
pub const RECORD_TYPE_SUBJECT_ROOT: &str = "subject_root";
/// The record type of a subject's close (Go `RecordTypeSubjectClose`).
pub const RECORD_TYPE_SUBJECT_CLOSE: &str = "subject_close";

/// Log membership (Go `MembershipLog`): every record of the book after the
/// root is a member (a per-subject book), the holder's own bookkeeping aside.
/// The root is then the book's first record.
pub const MEMBERSHIP_LOG: &str = "log";
/// The prefix of a field membership, `field:<pointer>` (Go
/// `MembershipFieldPrefix`): members are the records that cite the root and
/// carry the subject id at the RFC 6901 pointer into their header.
pub const MEMBERSHIP_FIELD_PREFIX: &str = "field:";
/// The name of the `subject_id` authenticated index (Go
/// `SubjectIDIndexName`).
pub const SUBJECT_ID_INDEX_NAME: &str = "subject_id";

// The holder's own bookkeeping record types the crate does not otherwise
// name (Go `RecordTypePolicy`, `RecordTypeBookClose`, `RecordTypeWindowOpen`,
// `RecordTypeWindowClose`).
const RECORD_TYPE_POLICY: &str = "disclosure_policy";
const RECORD_TYPE_BOOK_CLOSE: &str = "book_close";
const RECORD_TYPE_WINDOW_OPEN: &str = "window_open";
const RECORD_TYPE_WINDOW_CLOSE: &str = "window_close";

/// A subject convention refusal: the record breaks the convention (Go
/// `ErrInvalid`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid: {0}")]
pub struct SubjectError(pub String);

fn invalid<T>(message: impl Into<String>) -> Result<T, SubjectError> {
    Err(SubjectError(message.into()))
}

/// The statement of a `subject_root` record (Go `SubjectRootStatement`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectRootStatement {
    pub subject_kind: String,
    pub subject_id: String,
    pub membership: String,
}

impl SubjectRootStatement {
    /// The statement's JSON, as Go marshals it.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "subject_kind".into(),
            Value::String(self.subject_kind.clone()),
        );
        m.insert("subject_id".into(), Value::String(self.subject_id.clone()));
        m.insert("membership".into(), Value::String(self.membership.clone()));
        Value::Object(m)
    }

    /// Reads a `subject_root` statement as Go's strict decoder does
    /// (`readSubjectRoot`), then checks it ([`SubjectRootStatement::validate`]).
    pub fn read(statement: Option<&Value>) -> Result<Self, SubjectError> {
        let mut out = Self::default();
        go_decode_strict(
            statement,
            "subject_root statement",
            &mut [
                ("subject_kind", GoField::Str(&mut out.subject_kind)),
                ("subject_id", GoField::Str(&mut out.subject_id)),
                ("membership", GoField::Str(&mut out.membership)),
            ],
        )?;
        out.validate()?;
        Ok(out)
    }

    /// Go `validate`: the kind and id are named, and the membership is
    /// [`MEMBERSHIP_LOG`] or a well-formed field pointer.
    pub fn validate(&self) -> Result<(), SubjectError> {
        if self.subject_kind.is_empty() || self.subject_id.is_empty() {
            return invalid("a subject_root names its subject_kind and subject_id");
        }
        if self.membership == MEMBERSHIP_LOG || self.pointer().is_some() {
            return Ok(());
        }
        invalid(format!(
            "subject_root membership {:?} is neither {MEMBERSHIP_LOG:?} nor {MEMBERSHIP_FIELD_PREFIX:?} followed by a JSON pointer",
            self.membership
        ))
    }

    /// The membership's JSON pointer as its unescaped reference tokens, or
    /// `None` for log membership or a malformed one (Go `pointer`).
    pub fn pointer(&self) -> Option<Vec<String>> {
        let raw = self.membership.strip_prefix(MEMBERSHIP_FIELD_PREFIX)?;
        let raw = raw.strip_prefix('/')?;
        raw.split('/')
            .map(|token| {
                // RFC 6901 §3: "~" is escaped as "~0" and "/" as "~1"; any
                // other "~" is malformed. An empty token names the member "".
                let bytes = token.as_bytes();
                for (j, &b) in bytes.iter().enumerate() {
                    if b == b'~' && !matches!(bytes.get(j + 1), Some(b'0' | b'1')) {
                        return None;
                    }
                }
                Some(token.replace("~1", "/").replace("~0", "~"))
            })
            .collect()
    }

    fn is_log(&self) -> bool {
        self.membership == MEMBERSHIP_LOG
    }
}

/// The statement of a `subject_close` record (Go `SubjectCloseStatement`):
/// how many members the subject has (the root and the close are not members)
/// and the record id of the last, `""` when it has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectCloseStatement {
    pub members: u64,
    pub last: String,
}

impl SubjectCloseStatement {
    /// The statement's JSON, as Go marshals it.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("members".into(), Value::from(self.members));
        m.insert("last".into(), Value::String(self.last.clone()));
        Value::Object(m)
    }

    /// Reads a `subject_close` statement as Go's strict decoder does.
    pub fn read(statement: Option<&Value>) -> Result<Self, SubjectError> {
        let mut out = Self::default();
        go_decode_strict(
            statement,
            "subject_close statement",
            &mut [
                ("members", GoField::U64(&mut out.members)),
                ("last", GoField::Str(&mut out.last)),
            ],
        )?;
        Ok(out)
    }
}

/// One field of a struct Go's `encoding/json` decodes into.
enum GoField<'a> {
    Str(&'a mut String),
    U64(&'a mut u64),
}

/// Go's `decodeStrict` (`encoding/json/v2`, unknown members rejected) of a
/// statement into a struct of string and `uint64` fields ([`crate::gojson`]).
/// A statement that is absent is refused, as Go refuses empty input; Go
/// reads a `null` statement into the zero struct.
fn go_decode_strict(
    statement: Option<&Value>,
    what: &str,
    fields: &mut [(&str, GoField<'_>)],
) -> Result<(), SubjectError> {
    let Some(value) = statement else {
        return invalid(format!("{what}: unexpected end of JSON input"));
    };
    let Some(object) = gojson::object(value, what).map_err(SubjectError)? else {
        return Ok(());
    };
    let names: Vec<&str> = fields.iter().map(|(n, _)| *n).collect();
    for (at, member) in gojson::fields(object, &names, true, what).map_err(SubjectError)? {
        match &mut fields[at].1 {
            GoField::Str(s) => gojson::string(member, s, what),
            GoField::U64(n) => gojson::uint(member, n, what),
        }
        .map_err(SubjectError)?;
    }
    Ok(())
}

/// The record types that are never a subject's members: a `subject_root`, a
/// `subject_close` and the holder's bookkeeping (Go `subjectControl`). This
/// one rule decides membership for admission, the close's count, the
/// `subject_id` index and the verifier.
pub fn subject_control(record_type: &str) -> bool {
    record_type == RECORD_TYPE_SUBJECT_ROOT
        || record_type == RECORD_TYPE_SUBJECT_CLOSE
        || subject_bookkeeping(record_type)
}

/// The holder's own bookkeeping, never a subject's members (Go
/// `subjectBookkeeping`): an index root, a disclosure, an answered request,
/// the disclosure policy, a lifecycle record, and a window's or a book's own
/// open and close.
fn subject_bookkeeping(record_type: &str) -> bool {
    matches!(
        record_type,
        record_types::INDEX_ROOT
            | record_types::DISCLOSURE
            | record_types::REQUEST_ANSWERED
            | RECORD_TYPE_POLICY
            | record_types::LIFECYCLE
            | RECORD_TYPE_BOOK_CLOSE
            | RECORD_TYPE_WINDOW_OPEN
            | RECORD_TYPE_WINDOW_CLOSE
    )
}

fn str_member<'a>(header: &'a Map<String, Value>, name: &str) -> &'a str {
    header.get(name).and_then(Value::as_str).unwrap_or("")
}

fn record_type(header: &Map<String, Value>) -> &str {
    str_member(header, "record_type")
}

fn seq_of(header: &Map<String, Value>) -> u64 {
    header.get("seq").and_then(Value::as_u64).unwrap_or(0)
}

/// The targets of every link of `link_type` in a header, in header order.
pub(crate) fn links_to(header: &Map<String, Value>, link_type: LinkType) -> Vec<&str> {
    header
        .get("links")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|l| l.get("type").and_then(Value::as_str) == Some(link_type.as_str()))
        .filter_map(|l| l.get("target").and_then(Value::as_str))
        .collect()
}

/// The string at the reference tokens of a pointer into a header's JSON
/// form; `None` when a step is missing or the value is not a string (Go
/// `headerValueAt`). An array step is a decimal index written without
/// leading zeros or sign.
pub(crate) fn header_value_at<'a>(
    header: &'a Map<String, Value>,
    tokens: &[String],
) -> Option<&'a str> {
    let mut value: Option<&Value> = None;
    for (i, token) in tokens.iter().enumerate() {
        let next = if i == 0 {
            header.get(token)
        } else {
            match value? {
                Value::Object(m) => m.get(token),
                Value::Array(items) => {
                    let at: usize = token.parse().ok()?;
                    if at.to_string() != *token {
                        return None;
                    }
                    items.get(at)
                }
                _ => None,
            }
        };
        value = Some(next?);
    }
    match value {
        // The empty pointer names the whole header, an object.
        None => None,
        Some(v) => v.as_str(),
    }
}

/// One subject a book holds: its root's record id and seq, its statement,
/// and its close once it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub root: String,
    pub root_seq: u64,
    pub statement: SubjectRootStatement,
    pub close: Option<String>,
}

impl Subject {
    /// Whether `header`, a record after the root, is a member (Go
    /// `isMember`): never a control record; any other record of a log
    /// subject; for a field subject, one citing the root that carries the
    /// subject id at the pointer.
    pub fn is_member(&self, header: &Map<String, Value>) -> bool {
        if subject_control(record_type(header)) {
            return false;
        }
        if self.statement.is_log() {
            return true;
        }
        if !links_to(header, LinkType::Cites).contains(&self.root.as_str()) {
            return false;
        }
        let tokens = self.statement.pointer().unwrap_or_default();
        header_value_at(header, &tokens) == Some(self.statement.subject_id.as_str())
    }
}

/// The subjects a book holds, in the order of their roots, kept as records
/// join its log (Go `trackSubjectLocked` over `Book.subjects`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subjects {
    subjects: Vec<Subject>,
}

impl Subjects {
    /// No subjects.
    pub fn new() -> Self {
        Self::default()
    }

    /// The subjects, in the order of their roots.
    pub fn all(&self) -> &[Subject] {
        &self.subjects
    }

    /// The subject whose root is `record_id`.
    pub fn by_root(&self, record_id: &str) -> Option<&Subject> {
        self.subjects.iter().find(|s| s.root == record_id)
    }

    /// The subject whose declared id is `subject_id`.
    pub fn by_id(&self, subject_id: &str) -> Option<&Subject> {
        self.subjects
            .iter()
            .rev()
            .find(|s| s.statement.subject_id == subject_id)
    }

    /// Keeps the subjects as the record `record_id` joins the log (Go
    /// `trackSubjectLocked`). A `subject_root` whose statement does not read
    /// as one (a caller's own record type of that name sealed before the
    /// convention) declares no subject, so an older book opens as before;
    /// [`Subjects::check`] refuses a new one.
    pub fn track(&mut self, record_id: &str, header: &Map<String, Value>) {
        match record_type(header) {
            RECORD_TYPE_SUBJECT_ROOT => {
                if let Ok(statement) = SubjectRootStatement::read(header.get("statement")) {
                    self.subjects.push(Subject {
                        root: record_id.to_string(),
                        root_seq: seq_of(header),
                        statement,
                        close: None,
                    });
                }
            }
            RECORD_TYPE_SUBJECT_CLOSE => {
                let closes = links_to(header, LinkType::Closes);
                for s in &mut self.subjects {
                    if s.close.is_none() && closes.contains(&s.root.as_str()) {
                        s.close = Some(record_id.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    /// The `subject_close` statement `subject` would carry now, over the
    /// log's headers in seq order (Go `closeStatementLocked`).
    pub fn close_statement<'a, I>(subject: &Subject, log: I) -> SubjectCloseStatement
    where
        I: IntoIterator<Item = (&'a str, &'a Map<String, Value>)>,
    {
        let mut out = SubjectCloseStatement::default();
        for (id, header) in log {
            if seq_of(header) > subject.root_seq && subject.is_member(header) {
                out.members += 1;
                out.last = id.to_string();
            }
        }
        out
    }

    /// Refuses an entry that breaks the convention (Go
    /// `checkSubjectEntryLocked`): a malformed or second `subject_root`, a
    /// log root that is not the book's first record, a `subject_close` that
    /// is not the one the book computes, a record citing a field root
    /// without carrying its id, and a member sealed after its subject's
    /// close. `header` is the header as the book is about to commit it;
    /// `log` yields the book's records so far, `(record id, header)` in seq
    /// order, read only for a close.
    pub fn check<'a, I>(
        &self,
        book_id: &str,
        header: &Map<String, Value>,
        log: I,
    ) -> Result<(), SubjectError>
    where
        I: IntoIterator<Item = (&'a str, &'a Map<String, Value>)>,
    {
        match record_type(header) {
            RECORD_TYPE_SUBJECT_ROOT => {
                let statement = SubjectRootStatement::read(header.get("statement"))?;
                for s in &self.subjects {
                    if s.statement.subject_id == statement.subject_id {
                        return invalid(format!(
                            "the book already holds subject_root {} for subject {:?}",
                            s.root, statement.subject_id
                        ));
                    }
                    if s.statement.is_log() {
                        return invalid(format!(
                            "book {book_id} is the per-subject book of {:?} (its first record is a log subject_root); it roots no other subject",
                            s.statement.subject_id
                        ));
                    }
                }
                let seq = seq_of(header);
                if statement.is_log() && seq != 1 {
                    return invalid(format!(
                        "a log subject_root is the book's first record, not seq {seq}"
                    ));
                }
                Ok(())
            }
            RECORD_TYPE_SUBJECT_CLOSE => {
                let targets = links_to(header, LinkType::Closes);
                if targets.len() != 1 {
                    return invalid("a subject_close closes exactly one subject_root");
                }
                let Some(s) = self.subjects.iter().rev().find(|s| s.root == targets[0]) else {
                    return invalid(format!(
                        "subject_close names {}, which is not a subject_root of this book",
                        targets[0]
                    ));
                };
                if let Some(close) = &s.close {
                    return invalid(format!(
                        "subject {:?} is already closed by {close}",
                        s.statement.subject_id
                    ));
                }
                let stated = SubjectCloseStatement::read(header.get("statement"))?;
                let want = Self::close_statement(s, log);
                if stated != want {
                    return invalid(format!(
                        "subject_close states {} members ending {:?}; the book holds {} ending {:?}",
                        stated.members, stated.last, want.members, want.last
                    ));
                }
                Ok(())
            }
            t if subject_control(t) => Ok(()),
            _ => {
                let cites = links_to(header, LinkType::Cites);
                let mut member_of = Vec::new();
                for s in &self.subjects {
                    if !s.statement.is_log() && cites.contains(&s.root.as_str()) {
                        let tokens = s.statement.pointer().unwrap_or_default();
                        if header_value_at(header, &tokens) != Some(s.statement.subject_id.as_str())
                        {
                            return invalid(format!(
                                "a record citing subject_root {} carries the subject id {:?} at {}",
                                s.root,
                                s.statement.subject_id,
                                s.statement
                                    .membership
                                    .strip_prefix(MEMBERSHIP_FIELD_PREFIX)
                                    .unwrap_or(&s.statement.membership)
                            ));
                        }
                    }
                    if !s.is_member(header) {
                        continue;
                    }
                    if let Some(close) = &s.close {
                        return invalid(format!(
                            "subject {:?} was closed by {close}; a member sealed after its close is refused",
                            s.statement.subject_id
                        ));
                    }
                    member_of.push(s.statement.subject_id.clone());
                }
                if member_of.len() > 1 {
                    return invalid(format!(
                        "a record is a member of one subject, not of {member_of:?}"
                    ));
                }
                Ok(())
            }
        }
    }

    /// The `subject_id` index's key for a record (Go `NewSubjectIDIndex`'s
    /// `keyOf`), given in log order after [`Subjects::track`] has seen it:
    /// a root under its own id, a close under the id of the subject it
    /// closes, a member under its subject's id.
    pub fn key_of(&self, record_id: &str, header: &Map<String, Value>) -> Option<String> {
        match record_type(header) {
            RECORD_TYPE_SUBJECT_ROOT => self
                .subjects
                .iter()
                .find(|s| s.root == record_id)
                .map(|s| s.statement.subject_id.clone()),
            RECORD_TYPE_SUBJECT_CLOSE => {
                let closes = links_to(header, LinkType::Closes);
                self.subjects
                    .iter()
                    .find(|s| closes.contains(&s.root.as_str()))
                    .map(|s| s.statement.subject_id.clone())
            }
            _ => self
                .subjects
                .iter()
                .find(|s| s.is_member(header))
                .map(|s| s.statement.subject_id.clone()),
        }
    }
}

/// Every correlation identifier a header carries (Go `correlationIDs`;
/// Evidence Request -01 section 3.1.1): the whole value of its `subject_ref`,
/// then of its `correlation` member named `key`, the profile's designated
/// one, when that differs. A record with both is answered under both. A
/// `cites` link is no correlation member, so citing a `subject_root` puts a
/// record under nothing.
pub fn correlation_ids<'a>(header: &'a Map<String, Value>, key: Option<&str>) -> Vec<&'a str> {
    let [subject_ref, member] = correlation_values(header, key);
    subject_ref
        .into_iter()
        .chain(member.filter(|m| Some(*m) != subject_ref))
        .collect()
}

/// The two values [`correlation_ids`] reads, without allocating, for a scan
/// of a whole book.
pub(crate) fn correlation_values<'a>(
    header: &'a Map<String, Value>,
    key: Option<&str>,
) -> [Option<&'a str>; 2] {
    let text = |v: Option<&'a Value>| v.and_then(Value::as_str).filter(|s| !s.is_empty());
    [
        text(header.get("subject_ref")),
        text(key.and_then(|k| header.get("correlation")?.get(k))),
    ]
}

/// A record read from a verified bundle (Go `PeerRecord`), as
/// [`subjects_of_record`] reads it: its id, its seq, and its header when the
/// bundle disclosed one that verified.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerHeader<'a> {
    pub record_id: &'a str,
    pub header: Option<&'a Map<String, Value>>,
}

/// The subject ids of which the record `id` of a verified bundle is a
/// member, read from the bundle's verified headers alone (Go
/// `SubjectsOfRecord`). The root is a record of the member's own book with a
/// lower seq (seq 1 for a log root), and the member is one by
/// [`Subject::is_member`]. The result is sorted with no duplicates; it is
/// empty for a record that is no verified member, such as one whose root the
/// bundle does not carry. A book admits a record to one subject only, so two
/// ids mean the book that sealed it broke that rule; the caller decides.
pub fn subjects_of_record(records: &[PeerHeader<'_>], id: &str) -> Vec<String> {
    let Some(member) = records
        .iter()
        .rev()
        .find(|r| r.record_id == id && r.header.is_some())
        .and_then(|r| r.header)
    else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for r in records {
        let Some(h) = r.header else { continue };
        if record_type(h) != RECORD_TYPE_SUBJECT_ROOT || r.record_id == id {
            continue;
        }
        let Ok(statement) = SubjectRootStatement::read(h.get("statement")) else {
            continue;
        };
        // A book admits members to its own subjects only, after their root,
        // and a log root only as its first record.
        if str_member(member, "book_id") != str_member(h, "book_id")
            || seq_of(member) <= seq_of(h)
            || (statement.is_log() && seq_of(h) != 1)
        {
            continue;
        }
        let s = Subject {
            root: r.record_id.to_string(),
            root_seq: seq_of(h),
            statement,
            close: None,
        };
        if s.is_member(member) && !out.contains(&s.statement.subject_id) {
            out.push(s.statement.subject_id);
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn statement(membership: &str) -> SubjectRootStatement {
        SubjectRootStatement {
            subject_kind: "session".into(),
            subject_id: "x".into(),
            membership: membership.into(),
        }
    }

    #[test]
    fn membership_pointers() {
        for bad in ["", "field:", "field:x", "field:/a~2", "field:/a~", "logs"] {
            assert!(statement(bad).validate().is_err(), "{bad:?}");
        }
        assert_eq!(
            statement("field:/a~1b/~0c/").pointer(),
            Some(vec!["a/b".to_string(), "~c".to_string(), String::new()])
        );
        assert!(statement(MEMBERSHIP_LOG).validate().is_ok());
    }

    #[test]
    fn reads_statements_as_go_does() {
        let read = |v: Value| SubjectRootStatement::read(Some(&v));
        assert!(
            read(json!({"subject_kind":"k","subject_id":"i","membership":"log","extra":1}))
                .is_err()
        );
        assert!(
            read(json!({"Subject_Kind":"k","subject_id":"i","membership":"log"})).is_err(),
            "a member in another case is unknown (encoding/json/v2)"
        );
        let s = read(json!({"subject_kind":"k","subject_id":"i","membership":"log"})).unwrap();
        assert_eq!(s.subject_kind, "k");
        assert!(read(json!({"subject_kind":"k","subject_id":1,"membership":"log"})).is_err());
        assert!(SubjectRootStatement::read(None).is_err());
        let close = |v: Value| SubjectCloseStatement::read(Some(&v));
        assert_eq!(close(json!({"members":2,"last":"a"})).unwrap().members, 2);
        assert!(close(json!({"members":-1,"last":""})).is_err());
        assert!(close(json!({"members":1.5,"last":""})).is_err());
        assert_eq!(
            close(json!({"members":null})).unwrap(),
            SubjectCloseStatement::default()
        );
    }

    /// testdata/subject/admission.json (Go's subject_admission_vectors_test.go):
    /// every step admitted or refused as Go says, the `subject_id` index root
    /// after it, and the correlation identifiers each admitted record carries.
    #[test]
    fn admission_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../go/store/testdata/subject/admission.json"
        );
        let vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut steps = 0;
        for case in vectors["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let book_id = case["book_id"].as_str().unwrap();
            let mut subjects = Subjects::new();
            let mut log: Vec<(String, Map<String, Value>)> = Vec::new();
            let mut leaves: Vec<(String, String)> = Vec::new();
            for step in case["steps"].as_array().unwrap() {
                steps += 1;
                let note = step["note"].as_str().unwrap();
                let header = step["header"].as_object().unwrap().clone();
                let id = step["record_id"].as_str().unwrap().to_string();
                let got =
                    subjects.check(book_id, &header, log.iter().map(|(i, h)| (i.as_str(), h)));
                if step["expect"] == "ok" {
                    assert!(got.is_ok(), "{name}: {note}: {got:?}");
                    subjects.track(&id, &header);
                    let rt = record_type(&header);
                    if !matches!(
                        rt,
                        "index_root" | "window_open" | "window_close" | "book_close"
                    ) {
                        if let Some(key) = subjects.key_of(&id, &header) {
                            leaves.push((key, id.clone()));
                            leaves.sort();
                            leaves.dedup();
                        }
                    }
                    log.push((id, header));
                } else {
                    assert!(
                        got.is_err(),
                        "{name}: {note}: admitted, Go refuses it as {}",
                        step["expect"]
                    );
                }
                let hashes: Vec<[u8; 32]> = leaves
                    .iter()
                    .map(|(k, r)| crate::index::sorted_leaf_hash(k, r))
                    .collect();
                let want = &step["subject_id_index"];
                assert_eq!(want["index"], SUBJECT_ID_INDEX_NAME);
                assert_eq!(
                    want["size"].as_u64().unwrap(),
                    leaves.len() as u64,
                    "{name}: {note}"
                );
                assert_eq!(
                    want["root"].as_str().unwrap(),
                    hex::encode(crate::index::sorted_merkle_root(&hashes)),
                    "{name}: {note}"
                );
                assert_eq!(
                    step["checkpoint_commits"].as_bool().unwrap(),
                    !leaves.is_empty(),
                    "{name}: {note}"
                );
            }
            let held: Vec<(String, Vec<&str>)> = case["correlation"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    (
                        h["record_id"].as_str().unwrap().to_string(),
                        h["held_under"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|v| v.as_str().unwrap())
                            .collect(),
                    )
                })
                .collect();
            let ours: Vec<(String, Vec<&str>)> = log
                .iter()
                .map(|(id, h)| (id.clone(), correlation_ids(h, Some("exchange_id"))))
                .collect();
            assert_eq!(ours, held, "{name}: correlation");
        }
        assert!(steps > 70, "every case is read");
    }

    #[test]
    fn header_pointer_reads_arrays_by_canonical_index() {
        let h = json!({"a": [{"b": "x"}], "c": "y"});
        let h = h.as_object().unwrap();
        let at = |p: &[&str]| {
            header_value_at(h, &p.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .map(str::to_string)
        };
        assert_eq!(at(&["a", "0", "b"]), Some("x".into()));
        assert_eq!(at(&["a", "00", "b"]), None);
        assert_eq!(at(&["a", "+0", "b"]), None);
        assert_eq!(at(&["c"]), Some("y".into()));
        assert_eq!(at(&["a"]), None);
        assert_eq!(at(&[]), None);
    }
}
