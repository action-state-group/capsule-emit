//! A book on a shelf: one log id whose records the shelf seals, stores and
//! commits (Go `book.go`: `Open`'s recovery, `Append`, `CheckpointAt`; the
//! default authenticated indexes of `index_authenticated.go`).
//!
//! A record is sealed exactly as [`crate::seal`] seals it, its row is
//! written to `book_records`, and its id is appended to the book's CLL log:
//! two writes, not one transaction. Opening the book reconciles a crash
//! between them: every stored record is checked against the log position it
//! claims, a record stored but not yet in the log is appended again at its
//! `committed_at` and must land at its `seq`, and a log entry with no stored
//! record is corrupt (evidencebook#254 §2.3).

use super::log::{Checkpoint, Log};
use super::store::{self, StoredRecord};
use super::time::Time;
use super::{ShelfError, ShelfShared};
use crate::ask::{self, Book as AskBook, Entry as AskEntry, SealError, Sealed};
use crate::canonical;
use crate::record::{record_types, EpistemicType, Link, LinkType};
use crate::retention::RetentionState;
use crate::seal::{self, Producer, DEFAULT_DEVELOPER};
use crate::store::{CheckpointedLog, ConsistencyParts, Record, RecordSource};
use crate::subject::{
    SubjectCloseStatement, SubjectRootStatement, Subjects, RECORD_TYPE_SUBJECT_CLOSE,
    RECORD_TYPE_SUBJECT_ROOT, SUBJECT_ID_INDEX_NAME,
};
use crate::substrate::{Checkpoint as LogCheckpoint, StatedCheckpoint, SubstrateError};
use capsule_emit_artifact::{
    Artifact, Record as ArtifactRecord, RecordClass, RetentionState as Held,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Which authenticated indexes a book commits roots of (Go
/// `ShelfConfig.AuthenticatedIndexes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indexes {
    /// The defaults (Go `NewRecordIDIndex`, `NewSubjectIndex`,
    /// `NewSubjectIDIndex`): every record under its record id, under its
    /// `subject_ref`, and a subject's root, members and close under the
    /// subject's id ([`crate::subject`]). Each checkpoint first commits any
    /// changed root as an `index_root` record; the `subject_id` index's root
    /// only once it holds a leaf, so a book with no subject commits what it
    /// did before that index existed.
    Defaults,
    /// None: the book's checkpoints commit no `index_root` records, so its
    /// log holds its own records only.
    None,
}

/// One record to append (Go `Entry`, without field openings): the book
/// assigns its position and commit time, commits each payload by its
/// SHA-256, and keeps the payload bytes in the shelf's artifact store.
#[derive(Clone, Debug, PartialEq)]
pub struct BookEntry {
    pub record_type: String,
    pub epistemic_type: EpistemicType,
    pub links: Vec<Link>,
    pub subject_ref: Option<String>,
    pub principal_ref: Option<String>,
    pub counterparty_ref: Option<String>,
    pub correlation: BTreeMap<String, String>,
    pub event_time_claim: Option<Time>,
    /// The header's `statement`; `Value::Null` for none.
    pub statement: Value,
    /// Payload bytes, kept as originals `payload-1`, `payload-2`, ...
    pub payloads: Vec<Vec<u8>>,
}

impl BookEntry {
    /// An entry of `record_type` and `epistemic_type` with nothing else set.
    pub fn new(record_type: &str, epistemic_type: EpistemicType) -> Self {
        Self {
            record_type: record_type.to_string(),
            epistemic_type,
            links: Vec::new(),
            subject_ref: None,
            principal_ref: None,
            counterparty_ref: None,
            correlation: BTreeMap::new(),
            event_time_claim: None,
            statement: Value::Null,
            payloads: Vec::new(),
        }
    }
}

/// A committed record of a book, as the book holds it.
#[derive(Clone, Debug, PartialEq)]
pub struct BookRecord {
    pub seq: u64,
    pub record_id: String,
    /// The header's members, as stored.
    pub header: Map<String, Value>,
    /// The header's canonical bytes, as stored.
    pub header_bytes: Vec<u8>,
    /// The stored capsule (with `capsule_id`).
    pub capsule: Vec<u8>,
    /// The Producer Envelope.
    pub envelope: Vec<u8>,
    /// The capsule without `capsule_id`, in JCS: the record's octets, whose
    /// SHA-256 is the record id.
    pub body: Vec<u8>,
}

impl BookRecord {
    fn record_type(&self) -> &str {
        self.header
            .get("record_type")
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    fn subject_ref(&self) -> Option<&str> {
        self.header
            .get("subject_ref")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }

    fn links_to(&self, link_type: LinkType) -> Vec<&str> {
        links_to(&self.header, link_type)
    }
}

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

/// One of Go's default authenticated indexes (`SortedMerkleIndex`): an RFC
/// 9162 Merkle tree over sorted `(key, record id)` leaves.
struct SortedMerkleIndex {
    name: &'static str,
    key_of: fn(&BookRecord, &Subjects) -> Option<String>,
    /// A checkpoint commits a lazy index's root only once it holds a leaf,
    /// or once it has committed it before (Go `lazyIndex`).
    lazy: bool,
    leaves: Vec<(String, String)>,
}

impl SortedMerkleIndex {
    fn defaults() -> Vec<Self> {
        vec![
            SortedMerkleIndex {
                name: "record_id",
                key_of: |r, _| Some(r.record_id.clone()),
                lazy: false,
                leaves: Vec::new(),
            },
            SortedMerkleIndex {
                name: "subject_ref",
                key_of: |r, _| r.subject_ref().map(str::to_string),
                lazy: false,
                leaves: Vec::new(),
            },
            SortedMerkleIndex {
                name: SUBJECT_ID_INDEX_NAME,
                key_of: |r, subjects| subjects.key_of(&r.record_id, &r.header),
                lazy: true,
                leaves: Vec::new(),
            },
        ]
    }

    fn add(&mut self, record: &BookRecord, subjects: &Subjects) {
        let Some(key) = (self.key_of)(record, subjects) else {
            return;
        };
        let leaf = (key, record.record_id.clone());
        // Go orders strings by their bytes, as Rust does.
        if let Err(at) = self.leaves.binary_search(&leaf) {
            self.leaves.insert(at, leaf);
        }
    }

    /// `{index, root, size}`, as Go's `IndexRoot`.
    fn root(&self) -> Value {
        let hashes: Vec<[u8; 32]> = self
            .leaves
            .iter()
            .map(|(k, r)| crate::index::sorted_leaf_hash(k, r))
            .collect();
        json!({"index": self.name, "root": hex::encode(crate::index::sorted_merkle_root(&hashes)), "size": self.leaves.len()})
    }
}

pub(crate) struct BookState {
    pub(crate) records: Vec<BookRecord>,
    by_id: HashMap<String, usize>,
    indexes: Vec<SortedMerkleIndex>,
    /// The newest committed root of each index, as `{index, root, size}`.
    roots: HashMap<String, Value>,
    /// The subjects the book holds, kept with its records (Go
    /// `Book.subjects`).
    subjects: Subjects,
    /// Turns the subject convention's admission checks off, so a test can
    /// write the book an older writer or a dishonest one leaves (Go
    /// `forgeSubjects`).
    #[cfg(test)]
    pub(crate) forge_subjects: bool,
    /// A record already stored whose log append failed: it holds the next
    /// position until the append succeeds.
    pub(super) pending: Option<BookRecord>,
    pub(crate) released: bool,
}

pub(crate) struct BookCore {
    pub(crate) id: String,
    /// The `shelf_logs` kind its first record claims: a book's, or the
    /// journal's (evidencebook#461 §3).
    kind: &'static str,
    shared: Arc<ShelfShared>,
    pub(crate) log: Log,
    pub(crate) state: Mutex<BookState>,
}

/// A book on a shelf (Go `*Book` from `Shelf.Open`). Handles are cheap
/// clones of one book: the shelf keeps one per log id for its lifetime, so
/// two handles never give two records one position.
///
/// It implements [`RecordSource`], [`CheckpointedLog`] and [`ask::Book`],
/// so every answer path (`respond`, `answer`, the derivations) runs on it.
#[derive(Clone)]
pub struct ShelfBook(pub(crate) Arc<BookCore>);

impl ShelfBook {
    /// Open the book `id` on the shelf: reconcile its stored records with
    /// its log and rebuild its indexes.
    pub(crate) fn open(
        shared: Arc<ShelfShared>,
        id: &str,
        kind: &'static str,
        log: Log,
        indexes: Indexes,
    ) -> Result<Self, ShelfError> {
        let core = BookCore {
            id: id.to_string(),
            kind,
            shared,
            log,
            state: Mutex::new(BookState {
                records: Vec::new(),
                by_id: HashMap::new(),
                indexes: match indexes {
                    Indexes::Defaults => SortedMerkleIndex::defaults(),
                    Indexes::None => Vec::new(),
                },
                roots: HashMap::new(),
                subjects: Subjects::new(),
                #[cfg(test)]
                forge_subjects: false,
                pending: None,
                released: false,
            }),
        };
        {
            let mut state = core.lock();
            core.recover(&mut state)?;
            for index in &mut state.indexes {
                index.leaves.clear();
            }
            state.subjects = Subjects::new();
            let records = state.records.clone();
            for record in &records {
                core.index(&mut state, record);
            }
        }
        Ok(Self(Arc::new(core)))
    }

    /// The book's log id.
    pub fn id(&self) -> &str {
        &self.0.id
    }

    /// The number of committed records.
    pub fn size(&self) -> u64 {
        self.0.lock().records.len() as u64
    }

    /// Append `entry` as the next record (Go `Append`): seal it, keep its
    /// payloads in the artifact store (one put), store the record, append
    /// its id to the log, and index it, in that order. When the record is
    /// stored but its log append fails, it keeps its position and is
    /// committed first by the next write.
    pub fn append(&self, entry: &BookEntry) -> Result<BookRecord, ShelfError> {
        let mut state = self.0.lock();
        self.0.append_locked(&mut state, entry)
    }

    /// Append `entry` only as the book's record `seq`, the next one (Go
    /// `AppendAt`): a profile whose record names its own place builds it from
    /// the tail it read, and a write that landed in between refuses it with
    /// [`ShelfError::Busy`] instead of sealing a record whose place is wrong.
    /// A stored record awaiting its log append takes its place first, so
    /// `seq` is checked against the tail it makes.
    pub fn append_at(&self, seq: u64, entry: &BookEntry) -> Result<BookRecord, ShelfError> {
        let mut state = self.0.lock();
        self.0.flush_pending(&mut state)?;
        let next = state.records.len() as u64 + 1;
        if seq != next {
            return Err(ShelfError::Busy(format!(
                "record {seq} is not the book's next, {next}"
            )));
        }
        self.0.append_locked(&mut state, entry)
    }

    /// Seal a `subject_root` record declaring a subject (Go
    /// `SealSubjectRoot`), with the further header members `entry` gives;
    /// its record type, epistemic type and statement are the book's. It is
    /// refused when the statement is malformed, when the book already holds
    /// a root for the subject id or is another subject's per-subject book,
    /// and a log root anywhere but the book's first record.
    pub fn seal_subject_root(
        &self,
        statement: &SubjectRootStatement,
        entry: &BookEntry,
    ) -> Result<BookRecord, ShelfError> {
        statement.validate().map_err(|e| ShelfError::Invalid(e.0))?;
        let mut entry = entry.clone();
        entry.record_type = RECORD_TYPE_SUBJECT_ROOT.to_string();
        entry.epistemic_type = EpistemicType::ProducerClaim;
        entry.statement = statement.to_value();
        self.append(&entry)
    }

    /// Seal the `subject_close` of the subject rooted at `root` (Go
    /// `CloseSubject`): it counts the subject's members and names the last.
    /// A member sealed after it is refused, and a subject closes once. A
    /// record left pending joins the log first, so the count is the one the
    /// close's admission computes.
    pub fn close_subject(&self, root: &str) -> Result<BookRecord, ShelfError> {
        let mut state = self.0.lock();
        if state.released {
            return Err(ShelfError::Released);
        }
        self.0.flush_pending(&mut state)?;
        let Some(subject) = state.subjects.by_root(root) else {
            return Err(ShelfError::NotFound(format!("subject_root {root}")));
        };
        let statement: SubjectCloseStatement = Subjects::close_statement(
            subject,
            state
                .records
                .iter()
                .map(|r| (r.record_id.as_str(), &r.header)),
        );
        let mut entry = BookEntry::new(RECORD_TYPE_SUBJECT_CLOSE, EpistemicType::ProducerClaim);
        entry.links = vec![Link {
            link_type: LinkType::Closes,
            target: root.to_string(),
        }];
        entry.statement = statement.to_value();
        self.0.append_locked(&mut state, &entry)
    }

    /// The subjects the book holds, in the order of their roots.
    pub fn subjects(&self) -> Subjects {
        self.0.lock().subjects.clone()
    }

    /// Commit any changed index roots as records, then checkpoint the log
    /// at the shelf's clock (Go `Checkpoint`).
    pub fn checkpoint(&self) -> Result<Checkpoint, ShelfError> {
        let mut state = self.0.lock();
        self.0.checkpoint_locked(&mut state, None)
    }

    /// [`ShelfBook::checkpoint`] at `at`: a cadence cuts every log at the
    /// tick's minute (Go `CheckpointAt`).
    pub fn checkpoint_at(&self, at: Time) -> Result<Checkpoint, ShelfError> {
        let mut state = self.0.lock();
        self.0.checkpoint_locked(&mut state, Some(at))
    }

    /// Every checkpoint this book has kept, oldest first.
    pub fn checkpoints(&self) -> Result<Vec<Checkpoint>, ShelfError> {
        let rows = store::checkpoints(&self.0.shared.db(), &self.0.id)?;
        rows.iter().map(|r| Checkpoint::from_json(r)).collect()
    }

    /// The record `record_id`.
    pub fn get(&self, record_id: &str) -> Result<BookRecord, ShelfError> {
        let state = self.0.lock();
        state
            .by_id
            .get(record_id)
            .map(|&i| state.records[i].clone())
            .ok_or_else(|| ShelfError::NotFound(format!("record {record_id}")))
    }

    /// Every committed record, in seq order.
    pub fn records(&self) -> Vec<BookRecord> {
        self.0.lock().records.clone()
    }

    /// The committed record at `seq` (from 1), `None` past the book's end
    /// (Go `Query` over one seq).
    pub fn record_by_seq(&self, seq: u64) -> Option<BookRecord> {
        let i = usize::try_from(seq.checked_sub(1)?).ok()?;
        self.0.lock().records.get(i).cloned()
    }

    /// One payload, by its SHA-256 `digest`, of the record `record_id`,
    /// read from the artifact store when the record's retention state allows
    /// it (Go `ResolvePayload`). A record the book does not hold, or one that
    /// commits no such payload, is [`ShelfError::NotFound`]; a record whose
    /// state is `WITHHELD` or `DELETED` is [`ShelfError::Unavailable`]; a
    /// readable record whose original the store does not hold, or holds
    /// purged, is [`ShelfError::Corrupt`].
    pub fn resolve_payload(&self, record_id: &str, digest: &str) -> Result<Vec<u8>, ShelfError> {
        let state = self.0.lock();
        let commits = |r: &BookRecord| {
            r.header
                .get("payload_commitments")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|d| d.as_str() == Some(digest)))
        };
        let Some(at) = state
            .by_id
            .get(record_id)
            .copied()
            .filter(|&i| commits(&state.records[i]))
        else {
            return Err(ShelfError::NotFound(format!(
                "record {record_id} does not commit payload {digest}"
            )));
        };
        let view: Vec<&BookRecord> = state.records.iter().collect();
        let retention = super::records::retention_of(&view, at, self.0.now())?;
        if retention == "WITHHELD" || retention == "DELETED" {
            return Err(ShelfError::Unavailable(format!(
                "payload {digest} of record {record_id} is {retention}"
            )));
        }
        let held = match self.0.shared.originals.get(record_id) {
            Ok(held) => held,
            Err(capsule_emit_artifact::ArtifactError::NotFound) => {
                return Err(ShelfError::Corrupt(format!(
                    "record {record_id} is {retention} but the artifact store holds none of its originals"
                )))
            }
            Err(e) => return Err(ShelfError::Artifact(e.to_string())),
        };
        let mut found = false;
        for a in &held.artifacts {
            if a.content_sha256 != digest {
                continue;
            }
            if let (Held::Present, Some(content)) = (a.state, &a.content) {
                if hex::encode(Sha256::digest(content)) == digest {
                    return Ok(content.clone());
                }
            }
            found = true;
        }
        let what = if found {
            "holds it purged"
        } else {
            "does not hold it"
        };
        Err(ShelfError::Corrupt(format!(
            "payload {digest} of {record_id} is {retention} but the artifact store {what}"
        )))
    }
}

impl BookCore {
    pub(crate) fn lock(&self) -> MutexGuard<'_, BookState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn now(&self) -> Time {
        self.shared.now()
    }

    /// Go `recover`.
    fn recover(&self, state: &mut BookState) -> Result<(), ShelfError> {
        let stored = store::records(&self.shared.db(), &self.id)?;
        for (i, sr) in stored.iter().enumerate() {
            if sr.seq != i as u64 + 1 {
                return Err(ShelfError::Corrupt(format!(
                    "stored records are not dense at seq {}",
                    sr.seq
                )));
            }
            let record = decode_stored(sr)?;
            if record.header.get("book_id").and_then(Value::as_str) != Some(self.id.as_str()) {
                return Err(ShelfError::Corrupt(format!(
                    "record {} belongs to another book",
                    record.record_id
                )));
            }
            state
                .by_id
                .insert(record.record_id.clone(), state.records.len());
            state.records.push(record);
        }
        let committed = self.log.size()?;
        if committed > state.records.len() as u64 {
            return Err(ShelfError::Corrupt(format!(
                "substrate holds {committed} identities, store holds {} records",
                state.records.len()
            )));
        }
        let mut after = 0;
        while after < committed {
            let entries = self.log.entries(after, 0)?;
            if entries.is_empty() {
                return Err(ShelfError::Corrupt(format!(
                    "substrate scan stopped at {after} of {committed}"
                )));
            }
            for entry in entries {
                if entry.seq > committed
                    || state.records[entry.seq as usize - 1].record_id != hex::encode(&entry.value)
                {
                    return Err(ShelfError::Corrupt(format!(
                        "substrate seq {} is not stored record {}",
                        entry.seq,
                        state.records[entry.seq as usize - 1].record_id
                    )));
                }
                after = entry.seq;
            }
        }
        for record in &state.records[committed as usize..] {
            self.commit(record)?;
        }
        for record in &state.records {
            if record.record_type() == record_types::INDEX_ROOT {
                let s = record
                    .header
                    .get("statement")
                    .cloned()
                    .unwrap_or(Value::Null);
                let root = index_root(&s).ok_or_else(|| {
                    ShelfError::Corrupt(format!("index_root record {}", record.record_id))
                })?;
                let name = root["index"].as_str().unwrap_or_default().to_string();
                state.roots.insert(name, root);
            }
        }
        Ok(())
    }

    /// Append a stored record's id to the log at the time it says it was
    /// committed, and require it to land at its seq.
    fn commit(&self, record: &BookRecord) -> Result<(), ShelfError> {
        let at = record
            .header
            .get("committed_at")
            .and_then(Value::as_str)
            .and_then(Time::parse)
            .ok_or_else(|| ShelfError::Corrupt(format!("committed_at of {}", record.record_id)))?;
        let value = hex::decode(&record.record_id)
            .map_err(|_| ShelfError::Corrupt(format!("record id {}", record.record_id)))?;
        let seq = self.log.append(&value, at)?;
        if seq != record.seq {
            return Err(ShelfError::Corrupt(format!(
                "record {} landed at {seq}, not {}",
                record.record_id, record.seq
            )));
        }
        Ok(())
    }

    fn flush_pending(&self, state: &mut BookState) -> Result<(), ShelfError> {
        let Some(record) = state.pending.clone() else {
            return Ok(());
        };
        self.commit(&record).map_err(|e| {
            ShelfError::Log(format!(
                "record {} is stored but not yet committed: {e}",
                record.record_id
            ))
        })?;
        state.pending = None;
        self.admit(state, record);
        Ok(())
    }

    fn admit(&self, state: &mut BookState, record: BookRecord) {
        self.index(state, &record);
        state
            .by_id
            .insert(record.record_id.clone(), state.records.len());
        state.records.push(record);
    }

    /// Keeps the book's subjects and indexes as `record` joins the log, in
    /// log order (Go `admitLocked`: `trackSubjectLocked`, then
    /// `addAuthenticated`).
    fn index(&self, state: &mut BookState, record: &BookRecord) {
        state.subjects.track(&record.record_id, &record.header);
        // A root record is proven by the log, not by the index it commits;
        // indexing it would make every root commit the next one stale. A
        // window's open and close, and a book's close, are found by position
        // and commit no new index root (Go `addAuthenticated`).
        if matches!(
            record.record_type(),
            record_types::INDEX_ROOT | "window_open" | "window_close" | "book_close"
        ) {
            return;
        }
        let BookState {
            indexes, subjects, ..
        } = state;
        for index in indexes.iter_mut() {
            index.add(record, subjects);
        }
    }

    pub(super) fn append_locked(
        &self,
        state: &mut BookState,
        entry: &BookEntry,
    ) -> Result<BookRecord, ShelfError> {
        if state.released {
            return Err(ShelfError::Released);
        }
        self.flush_pending(state)?;
        let seq = state.records.len() as u64 + 1;
        let committed_at = self.now().truncate(Duration::from_micros(1));
        let mut header = seal::header(
            &self.id,
            seq,
            &committed_at.rfc3339_nano(),
            &AskEntry {
                record_type: entry.record_type.clone(),
                epistemic_type: entry.epistemic_type,
                links: entry.links.clone(),
                statement: entry.statement.clone(),
            },
        )?;
        header.event_time_claim = entry.event_time_claim.map(Time::rfc3339_nano);
        header.subject_ref = entry.subject_ref.clone().filter(|s| !s.is_empty());
        header.principal_ref = entry.principal_ref.clone().filter(|s| !s.is_empty());
        header.counterparty_ref = entry.counterparty_ref.clone().filter(|s| !s.is_empty());
        if let Some(key) = entry
            .correlation
            .keys()
            .find(|k| !self.shared.correlation_members.contains(k))
        {
            return Err(ShelfError::Invalid(format!(
                "correlation member {key:?} is not one the profile writes"
            )));
        }
        header.correlation = entry
            .correlation
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        header.payload_commitments = entry
            .payloads
            .iter()
            .map(|p| hex::encode(Sha256::digest(p)))
            .collect();
        if !header.payload_commitments.is_empty() {
            header.retention_state = Some(RetentionState::Available);
        }
        // The subject convention's admission (Go `checkSubjectEntryLocked`),
        // on the header as the book is about to commit it.
        // The header is checked in its canonical form, the one the book
        // stores and tracks its subjects from (on admit and on reopen), so a
        // statement is read one way only, whatever order its caller gave its
        // members in.
        let header_value: Value = serde_json::to_value(&header)
            .ok()
            .and_then(|v| canonical::jcs(&v).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| ShelfError::Invalid("header has no canonical form".into()))?;
        #[cfg(test)]
        let forge = state.forge_subjects;
        #[cfg(not(test))]
        let forge = false;
        if !forge {
            if let Value::Object(h) = &header_value {
                state
                    .subjects
                    .check(
                        &self.id,
                        h,
                        state
                            .records
                            .iter()
                            .map(|r| (r.record_id.as_str(), &r.header)),
                    )
                    .map_err(|e| ShelfError::Invalid(e.0))?;
            }
        }
        let developer = if self.shared.developer.is_empty() {
            DEFAULT_DEVELOPER
        } else {
            &self.shared.developer
        };
        let sealed = seal::seal_record(
            &header,
            &Producer {
                operator: &self.shared.operator,
                developer,
                signer: self.shared.signer.as_ref(),
            },
        )?;
        // Originals are written after sealing, with the record they belong
        // to, in one put: the artifact store never holds bytes no record
        // commits.
        if !entry.payloads.is_empty() {
            let artifacts = entry
                .payloads
                .iter()
                .enumerate()
                .map(|(i, p)| Artifact {
                    name: format!("payload-{}", i + 1),
                    binding: String::new(),
                    content: Some(p.clone()),
                    state: Held::Present,
                    content_sha256: String::new(),
                })
                .collect();
            self.shared
                .originals
                .put(&ArtifactRecord {
                    capsule_id: sealed.record_id.clone(),
                    class: RecordClass::CAPSULE,
                    capsule: sealed.capsule.clone(),
                    producer_envelope: sealed.envelope.clone(),
                    artifacts,
                })
                .map_err(|e| ShelfError::Artifact(format!("store originals: {e}")))?;
        }
        let stored = StoredRecord {
            seq,
            record_id: sealed.record_id.clone(),
            header: sealed.header.clone(),
            capsule: sealed.capsule.clone(),
            envelope: sealed.envelope.clone(),
        };
        store::put_record(&mut self.shared.db(), &self.id, self.kind, &stored)?;
        let record = BookRecord {
            seq,
            record_id: sealed.record_id,
            header: header_map(&sealed.header)?,
            header_bytes: sealed.header,
            capsule: sealed.capsule,
            envelope: sealed.envelope,
            body: sealed.body,
        };
        if let Err(e) = self.commit(&record) {
            state.pending = Some(record.clone());
            return Err(ShelfError::Log(format!(
                "record {} is stored but not yet committed; it keeps seq {seq} and is retried first: {e}",
                record.record_id
            )));
        }
        self.admit(state, record.clone());
        Ok(record)
    }

    pub(crate) fn checkpoint_locked(
        &self,
        state: &mut BookState,
        at: Option<Time>,
    ) -> Result<Checkpoint, ShelfError> {
        if state.released {
            return Err(ShelfError::Released);
        }
        self.flush_pending(state)?;
        self.checkpoint_roots(state, at)
    }

    fn checkpoint_roots(
        &self,
        state: &mut BookState,
        at: Option<Time>,
    ) -> Result<Checkpoint, ShelfError> {
        for i in 0..state.indexes.len() {
            let root = state.indexes[i].root();
            let name = root["index"].as_str().unwrap_or_default().to_string();
            if state.roots.get(&name) == Some(&root) {
                continue;
            }
            // A lazy index's empty root is committed only once the book has
            // committed that index before (Go `checkpointAtLocked`).
            if state.indexes[i].lazy
                && state.indexes[i].leaves.is_empty()
                && !state.roots.contains_key(&name)
            {
                continue;
            }
            let mut statement = root.clone();
            statement["as_of_seq"] = json!(state.records.len());
            let mut entry = BookEntry::new(record_types::INDEX_ROOT, EpistemicType::DerivedMetric);
            entry.statement = statement;
            self.append_locked(state, &entry)?;
            state.roots.insert(name, root);
        }
        let when = at.unwrap_or_else(|| self.now());
        let cp = self.log.checkpoint(when)?;
        store::put_checkpoint(&mut self.shared.db(), &self.id, &cp.id, &cp.to_json())?;
        Ok(cp)
    }
}

/// `{index, root, size}` of an `index_root` statement (Go's `IndexRoot`).
fn index_root(statement: &Value) -> Option<Value> {
    Some(json!({
        "index": statement.get("index")?.as_str()?,
        "root": statement.get("root")?.as_str()?,
        "size": statement.get("size")?.as_u64()?,
    }))
}

fn header_map(header: &[u8]) -> Result<Map<String, Value>, ShelfError> {
    match serde_json::from_slice(header) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(ShelfError::Corrupt(
            "a record header is not a JSON object".into(),
        )),
    }
}

/// The top-level Capsule member through which a capsule its caller sealed
/// carries its own record header (Go `RecordHeaderMember`).
pub const RECORD_HEADER_MEMBER: &str = "evidence_record_header";

/// Re-derive a record from its durable form and check that the header bytes
/// are canonical and are what the capsule commits (Go `decodeStored`): as
/// its `agent_input_digest` (a record the book sealed) or carried in
/// [`RECORD_HEADER_MEMBER`] (a record its caller sealed), never both.
pub(crate) fn decode_stored(sr: &StoredRecord) -> Result<BookRecord, ShelfError> {
    let corrupt = |why: &str| ShelfError::Corrupt(format!("record {}: {why}", sr.record_id));
    let header_value: Value =
        serde_json::from_slice(&sr.header).map_err(|_| corrupt("header is not JSON"))?;
    if canonical::jcs(&header_value).ok().as_deref() != Some(sr.header.as_slice()) {
        return Err(corrupt("header is not canonical"));
    }
    let header = match header_value {
        Value::Object(m) => m,
        _ => return Err(corrupt("header is not an object")),
    };
    if header.get("seq").and_then(Value::as_u64) != Some(sr.seq) {
        return Err(corrupt("header seq disagrees with store"));
    }
    let capsule: Value =
        serde_json::from_slice(&sr.capsule).map_err(|_| corrupt("capsule is not JSON"))?;
    // The capsule verifies as Go's capsule-emit `VerifyCapsule` checks it: AAC
    // format 4 under JCS only, then Class 1 verification.
    if capsule.get("format_version").and_then(Value::as_str) != Some(seal::FORMAT_VERSION)
        || capsule.get("canonicalization_id").and_then(Value::as_str)
            != Some(canonical::CANONICALIZATION_JCS)
    {
        return Err(corrupt("capsule is not AAC format 4 under JCS"));
    }
    let strict = agent_action_capsule::verify::decode_capsule_json(&sr.capsule)
        .map_err(|_| corrupt("capsule is not strict JSON"))?;
    let class1 = agent_action_capsule::verify::verify(&strict, None);
    if !class1.ok {
        let codes: Vec<&str> = class1.findings.iter().map(|f| f.code.as_str()).collect();
        return Err(corrupt(&format!(
            "capsule fails Class 1 verification: {}",
            codes.join(", ")
        )));
    }
    let id = canonical::compute_capsule_id(&capsule).map_err(|_| corrupt("capsule"))?;
    if capsule.get("capsule_id").and_then(Value::as_str) != Some(sr.record_id.as_str())
        || id != sr.record_id
    {
        return Err(corrupt("capsule does not verify as that id"));
    }
    let header_digest = hex::encode(Sha256::digest(&sr.header));
    let attestation = capsule.get("model_attestation"); // vocabulary-gate: AAC capsule member
    let committed = attestation
        .and_then(|a| a.pointer("/compute_attestation/agent_input_digest"))
        .and_then(Value::as_str)
        == Some(header_digest.as_str());
    let inline = capsule.get(RECORD_HEADER_MEMBER);
    match (inline, committed) {
        (Some(_), true) => return Err(corrupt("capsule commits its header twice")),
        (Some(carried), false) => {
            if canonical::jcs(carried).ok().as_deref() != Some(sr.header.as_slice()) {
                return Err(corrupt("capsule carries a header other than its record's"));
            }
        }
        (None, false) => return Err(corrupt("capsule does not commit its header")),
        (None, true) => {}
    }
    // The time marker member (evidencebook#1330), when present, is well
    // formed and says what the header says.
    let marker = crate::time_marker::read_time_marker(&capsule).map_err(|why| corrupt(&why))?;
    if marker.known {
        let record_header: crate::record::Header = serde_json::from_slice(&sr.header)
            .map_err(|_| corrupt("header is not a record header"))?;
        crate::time_marker::check_time_marker_header(&marker, &record_header)
            .map_err(|why| corrupt(&why))?;
    }
    let mut body = capsule;
    if let Some(m) = body.as_object_mut() {
        m.remove("capsule_id");
        for field in canonical::LOCAL_ONLY_FIELDS {
            m.remove(*field);
        }
    }
    Ok(BookRecord {
        seq: sr.seq,
        record_id: sr.record_id.clone(),
        header,
        header_bytes: sr.header.clone(),
        capsule: sr.capsule.clone(),
        envelope: sr.envelope.clone(),
        body: canonical::jcs(&body).map_err(|_| corrupt("capsule"))?,
    })
}

impl ShelfBook {
    fn held(&self, i: usize) -> Option<Record> {
        let state = self.0.lock();
        state.records.get(i).map(|r| Record {
            leaf_index: r.seq - 1,
            digest: r.record_id.clone(),
            body: r.body.clone(),
        })
    }
}

impl RecordSource for ShelfBook {
    fn record_by_digest(&self, digest: &str) -> Option<Record> {
        let i = *self.0.lock().by_id.get(digest)?;
        self.held(i)
    }

    fn record_at(&self, leaf_index: u64) -> Option<Record> {
        self.held(usize::try_from(leaf_index).ok()?)
    }

    fn correlation(&self, id: &str) -> Vec<u64> {
        // A record carrying the profile's first correlation member is held
        // under it alone; only one carrying no such member is held under
        // its subject_ref. Go's book holds a record under its schema's first
        // correlation member, so a profile listing that member first answers
        // as Go does on the same file.
        let key = self
            .0
            .shared
            .correlation_members
            .first()
            .map(String::as_str);
        // A record citing a subject_root is held under that subject's id
        // first (the subject convention v0; Go `bookView.correlationOf`).
        let state = self.0.lock();
        state
            .records
            .iter()
            .filter(|r| {
                let held = state.subjects.cited_subject_id(&r.header).or_else(|| {
                    key.and_then(|k| r.header.get("correlation")?.get(k))
                        .and_then(Value::as_str)
                        .filter(|e| !e.is_empty())
                        .or_else(|| r.subject_ref())
                });
                held == Some(id)
            })
            .map(|r| r.seq - 1)
            .collect()
    }

    fn citing(&self, half: &str) -> Vec<u64> {
        self.0
            .lock()
            .records
            .iter()
            .filter(|r| r.links_to(LinkType::Cites).contains(&half))
            .map(|r| r.seq - 1)
            .collect()
    }

    fn header_of(&self, record: &Record) -> Option<Map<String, Value>> {
        let state = self.0.lock();
        let held = state
            .records
            .get(usize::try_from(record.leaf_index).ok()?)?;
        (held.record_id == record.digest).then(|| held.header.clone())
    }
}

fn substrate_error(e: ShelfError) -> SubstrateError {
    SubstrateError::Store(e.to_string())
}

impl CheckpointedLog for ShelfBook {
    fn leaf_count(&self) -> Result<u64, SubstrateError> {
        Ok(self.size())
    }

    fn stated_checkpoints(&self) -> Result<Vec<StatedCheckpoint>, SubstrateError> {
        let checkpoints = self.checkpoints().map_err(substrate_error)?;
        checkpoints
            .into_iter()
            .map(|cp| {
                let verified = cll::checkpoint::verify_checkpoint_cose_offline(&cp.statement);
                let decoded = verified.decoded.filter(|_| verified.ok).ok_or_else(|| {
                    SubstrateError::Store("a kept checkpoint does not verify".into())
                })?;
                Ok(StatedCheckpoint {
                    checkpoint: LogCheckpoint::from_log(decoded.to_checkpoint_record()),
                    statement: cp.statement,
                })
            })
            .collect()
    }

    fn inclusion_path(
        &self,
        leaf_index: u64,
        mmr_size: u64,
    ) -> Result<Vec<[u8; 32]>, SubstrateError> {
        self.0
            .log
            .inclusion_path(leaf_index, mmr_size)
            .map_err(substrate_error)
    }

    fn consistency_parts(&self, from: u64, to: u64) -> Result<ConsistencyParts, SubstrateError> {
        self.0
            .log
            .consistency_parts(from, to)
            .map_err(substrate_error)
    }
}

impl AskBook for ShelfBook {
    fn len(&self) -> u64 {
        self.size()
    }

    fn now(&self) -> String {
        self.0.now().rfc3339_nano()
    }

    fn seal(&mut self, entry: &ask::Entry) -> Result<Sealed, SealError> {
        let mut book_entry = BookEntry::new(&entry.record_type, entry.epistemic_type);
        book_entry.links = entry.links.clone();
        book_entry.statement = entry.statement.clone();
        let record = self
            .append(&book_entry)
            .map_err(|e| SealError(e.to_string()))?;
        Ok(Sealed {
            committed_at: record
                .header
                .get("committed_at")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            record_id: record.record_id,
        })
    }

    fn checkpoint(&mut self) -> Result<(), SealError> {
        ShelfBook::checkpoint(self)
            .map(drop)
            .map_err(|e| SealError(e.to_string()))
    }
}
