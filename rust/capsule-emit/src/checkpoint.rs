//! Checkpointing over this crate's ledger (`<ledger_dir>/capsules.jsonl`):
//! an append-only MMR over `capsule_id` leaves, a periodic signed checkpoint,
//! and opt-in witness registration.
//!
//! The substrate is the checkpointed-local-log (`cll`) crate, directly (see
//! `crate::substrate`): the MMR, its durable node store, the root, the
//! signature, the COSE wire form, `checkpoints.jsonl` and inclusion proofs,
//! with the monotonicity and rewrite guards around them. The on-disk shape is
//! the one the Python checkpointed-local-log reference reads and writes, so
//! the two can share a `checkpoints.jsonl`. This module keeps the policy around it: which
//! `capsules.jsonl` lines to fold, when to cut (cadence, push-time coverage,
//! padding), what time a checkpoint commits to, and witness registration.
//!
//! **Durable node store.** MMR node hashes persist to
//! `<ledger_dir>/mmr_nodes.dat`, so a restart re-hashes only the leaves
//! appended since the last clean stop, not the whole ledger, which matters
//! for a long-running process. The resulting MMR (roots, peaks, proofs) is
//! the same as an in-memory rebuild.
//!
//! **Policy:** the age clock runs from the FIRST unwitnessed entry (never
//! from the last checkpoint, and never while the log is caught up: only if
//! there is new activity); a checkpoint is flushed on shutdown; witness
//! registration is best-effort and retried, and an unreachable witness never
//! blocks local checkpointing. See `tick`, `reconnect`,
//! `checkpoint_on_shutdown` and `retry_pending_witnesses`.
//!
//! **Signing goes only through [`CheckpointSigner`]**: this
//! module never calls `ed25519_dalek::Signer` directly, so the caller's
//! already-loaded key (`capsule_emit::keys::KeyPair::signing_key`, which
//! implements it) is reused as-is, never a second key.
//! `tests/evidencebook_parity.rs` pins the output byte for byte, with and
//! without padding.

use crate::anchor::AnchorClient;
use crate::substrate::{record_id_from_hex, CllSubstrate, RECORD_ID_LEN};
pub use crate::substrate::{
    verify_inclusion, CheckpointLog, CheckpointRecord, CheckpointSignError, CheckpointSigner,
    CheckpointWitness, InclusionProof, OpenReport, SubstrateError,
};
use cll::log::{Timestamp, WitnessReceiptState, WitnessState, MAX_REASON_BYTES, MAX_SCAN_LIMIT};
use cll::scrapi::ScrapiClient;
use cll::witness_delivery::{HttpWitnessClient, Receipt, SubmitError, Submitter};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Witness receipts obtained after their checkpoint was written, one JSON line
/// each, next to `checkpoints.jsonl` (which is append-only and holds
/// checkpoints only). A push-time cut is written before any witness sees it;
/// its receipt arrives on a later tick and is recorded here. Same role as the
/// Python ledger's witness-backfill entries.
///
/// What a reader can rely on, and what it cannot:
/// - [`read_witness_backfills`] returns only complete lines (a final line with
///   no newline is a write cut short and is ignored), and skips each line that
///   is not valid UTF-8 JSON of the right shape on its own, never the rest.
/// - [`effective_witnesses`] merges a backfill into a checkpoint only if the
///   receipt is bound to that checkpoint: same `mmr_size` and `root`, and an
///   `entry_hash` equal to `sha256(bytes.fromhex(checkpoint.digest()))`, the
///   check the Python verifier calls "bound to this checkpoint". A receipt
///   copied from another checkpoint is dropped.
/// - Each ignored line, and each receipt recorded for a checkpoint but not
///   bound to it, is logged on stderr: one `[checkpoint] ignoring ...` line
///   naming the line number or the checkpoint's `mmr_size`, and why.
/// - The receipt's own signature is NOT checked here: that needs the
///   witness's public key, which a verifier pins (a witness directory). A
///   merged receipt is "recorded for this checkpoint", not "verified".
pub const WITNESS_BACKFILL_FILE: &str = "witness-backfill.jsonl";

/// One witness receipt for the checkpoint at `mmr_size` with `root`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WitnessBackfill {
    pub mmr_size: u64,
    pub root: String,
    pub witness: CheckpointWitness,
}

/// The backfills recorded next to `checkpoints_path`, in file order: complete
/// lines only, each unreadable line skipped on its own. A missing file is no
/// backfills.
pub fn read_witness_backfills(checkpoints_path: &Path) -> Vec<WitnessBackfill> {
    let (backfills, ignored) = read_witness_backfills_noting(checkpoints_path);
    for why in ignored {
        eprintln!("[checkpoint] {why}");
    }
    backfills
}

/// [`read_witness_backfills`], with one message per line it ignores.
fn read_witness_backfills_noting(checkpoints_path: &Path) -> (Vec<WitnessBackfill>, Vec<String>) {
    let mut ignored = Vec::new();
    let Ok(bytes) = std::fs::read(checkpoints_path.with_file_name(WITNESS_BACKFILL_FILE)) else {
        return (Vec::new(), ignored);
    };
    let complete_len = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    if complete_len < bytes.len() {
        ignored.push(format!(
            "ignoring the last line of {WITNESS_BACKFILL_FILE}: it has no newline (a write cut short)"
        ));
    }
    if complete_len == 0 {
        return (Vec::new(), ignored);
    }
    let mut backfills = Vec::new();
    for (i, line) in bytes[..complete_len - 1].split(|b| *b == b'\n').enumerate() {
        let parsed = std::str::from_utf8(line)
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_str(text).map_err(|e| e.to_string()));
        match parsed {
            Ok(backfill) => backfills.push(backfill),
            Err(why) => ignored.push(format!(
                "ignoring line {} of {WITNESS_BACKFILL_FILE}: {why}",
                i + 1
            )),
        }
    }
    (backfills, ignored)
}

/// The `entry_hash` a `/checkpoints` receipt for `cp` carries:
/// `sha256(bytes.fromhex(digest))`.
fn bound_entry_hash(cp: &CheckpointRecord) -> Option<String> {
    use sha2::{Digest, Sha256};
    let digest = hex::decode(cp.digest()).ok()?;
    Some(hex::encode(Sha256::digest(digest)))
}

/// The `entry_hash` a SCRAPI receipt carries: `sha256` of the checkpoint's
/// COSE octets, which is the leaf entry the service registers.
fn bound_scrapi_entry_hash(cose: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(cose))
}

/// `cp`'s own witnesses merged with the backfills bound to it (see
/// [`WITNESS_BACKFILL_FILE`] for what "bound" checks and what it does not),
/// one entry per witness URL: a backfill replaces an entry for the same URL,
/// and a new URL is appended, in file order.
///
/// A receipt from a `scrapi+` entry (see [`scrapi_base`]) is bound by the
/// COSE octets, which this form does not have: it is ignored here. Use
/// [`effective_witnesses_with_cose`] where the checkpoint's COSE is held.
pub fn effective_witnesses(
    cp: &CheckpointRecord,
    backfills: &[WitnessBackfill],
) -> Vec<CheckpointWitness> {
    effective_witnesses_with_cose(cp, None, backfills)
}

/// [`effective_witnesses`] for a checkpoint whose COSE-wire form `cose` is
/// known: a receipt from a `scrapi+` entry binds when its `entry_hash` is
/// `sha256(cose)`, every other receipt as in [`effective_witnesses`]. The
/// entry's prefix, not the receipt, says which rule applies, since a stored
/// receipt does not name its scheme.
pub fn effective_witnesses_with_cose(
    cp: &CheckpointRecord,
    cose: Option<&[u8]>,
    backfills: &[WitnessBackfill],
) -> Vec<CheckpointWitness> {
    let (witnesses, ignored) = effective_witnesses_noting_cose(cp, cose, backfills);
    for why in ignored {
        eprintln!("[checkpoint] {why}");
    }
    witnesses
}

/// [`effective_witnesses`], with one message per receipt recorded for `cp`
/// but not bound to it.
#[cfg(test)]
fn effective_witnesses_noting(
    cp: &CheckpointRecord,
    backfills: &[WitnessBackfill],
) -> (Vec<CheckpointWitness>, Vec<String>) {
    effective_witnesses_noting_cose(cp, None, backfills)
}

/// [`effective_witnesses_with_cose`], with one message per receipt recorded
/// for `cp` but not bound to it.
fn effective_witnesses_noting_cose(
    cp: &CheckpointRecord,
    cose: Option<&[u8]>,
    backfills: &[WitnessBackfill],
) -> (Vec<CheckpointWitness>, Vec<String>) {
    let mut witnesses = cp.witnesses.clone();
    let mut ignored = Vec::new();
    let Some(bound) = bound_entry_hash(cp) else {
        return (witnesses, ignored);
    };
    for b in backfills
        .iter()
        .filter(|b| b.mmr_size == cp.mmr_size && b.root == cp.root)
    {
        let expected = if scrapi_base(&b.witness.ts_url).is_some() {
            cose.map(bound_scrapi_entry_hash)
        } else {
            Some(bound.clone())
        };
        if expected.as_deref() != Some(b.witness.entry_hash.as_str()) {
            ignored.push(format!(
                "ignoring the receipt from {} recorded for checkpoint {}: its entry_hash is not \
                 bound to this checkpoint",
                b.witness.ts_url, cp.mmr_size
            ));
            continue;
        }
        match witnesses.iter_mut().find(|w| w.ts_url == b.witness.ts_url) {
            Some(existing) => *existing = b.witness.clone(),
            None => witnesses.push(b.witness.clone()),
        }
    }
    (witnesses, ignored)
}

/// Append one backfill line. If the file ends in a write cut short (no final
/// newline), a newline goes first, so the torn tail stays one unreadable line
/// and the new record is not glued onto it.
fn append_witness_backfill(
    checkpoints_path: &Path,
    backfill: &WitnessBackfill,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let path = checkpoints_path.with_file_name(WITNESS_BACKFILL_FILE);
    let mut line = serde_json::to_string(backfill).map_err(std::io::Error::other)?;
    line.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    let len = file.metadata()?.len();
    if len > 0 {
        let mut last = [0u8; 1];
        file.seek(SeekFrom::Start(len - 1))?;
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            line.insert(0, '\n');
        }
    }
    file.write_all(line.as_bytes())?;
    file.sync_data()
}

#[derive(Debug, thiserror::Error)]
pub enum CheckpointStateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("node store error: {0}")]
    NodeStore(String),
    #[error("checkpoints.jsonl error: {0}")]
    Store(String),
    #[error("mmr error: {0}")]
    Mmr(String),
    #[error("checkpoint error: {0}")]
    Checkpoint(String),
    #[error("signer error: {0}")]
    Signer(String),
    #[error(
        "durable node store at {path} indexes {stored_leaves} leaves but capsules.jsonl only has \
         {ledger_leaves} -- the node store is AHEAD of the ledger it is meant to index; refusing \
         to trust it rather than checkpoint a possibly-fabricated MMR state"
    )]
    NodeStoreAheadOfLedger {
        path: String,
        stored_leaves: u64,
        ledger_leaves: u64,
    },
    #[error(
        "durable node store leaf {leaf_index} is {stored_leaf} but capsules.jsonl's capsule_id at \
         that index ({capsule_id}) leaf-hashes to {expected_leaf} -- the chain has been REWRITTEN \
         under the node store (e.g. a migration/backfill that edited capsules.jsonl without \
         rebuilding mmr_nodes.dat); refusing to checkpoint a commitment over superseded leaves"
    )]
    NodeStoreDivergedFromLedger {
        leaf_index: u64,
        capsule_id: String,
        stored_leaf: String,
        expected_leaf: String,
    },
    #[error("capsules.jsonl line {line}: not valid JSON: {source}")]
    MalformedLine {
        line: usize,
        source: crate::jcs::DecodeError,
    },
    #[error("capsules.jsonl line {line}: missing or non-string capsule_id field")]
    MissingCapsuleId { line: usize },
    #[error(
        "capsules.jsonl line {line}: capsule_id {capsule_id:?} is not {RECORD_ID_LEN} bytes of hex"
    )]
    BadCapsuleId { line: usize, capsule_id: String },
    #[error("cannot checkpoint an empty MMR (no leaves appended yet)")]
    EmptyMmr,
    #[error(
        "MMR size {current_size} is not greater than the previous checkpoint's size {prev_size} \
         -- monotonicity violated"
    )]
    RollbackSize { current_size: u64, prev_size: u64 },
    #[error(
        "MMR root at the previous checkpoint's size ({prev_size}) is {actual_root} but that \
         checkpoint recorded root {recorded_root} -- the log has been mutated since"
    )]
    RollbackRoot {
        prev_size: u64,
        actual_root: String,
        recorded_root: String,
    },
    #[error("capsule_id {capsule_id} is not in capsules.jsonl -- nothing to cover")]
    CapsuleNotInLedger { capsule_id: String },
    #[error("padding to the checkpoint bucket failed: {0}")]
    Padding(String),
    #[error(
        "padded the ledger to {padded_to} lines but only {folded} are readable in \
         capsules.jsonl -- refusing to cut an unpadded checkpoint"
    )]
    PaddingNotFolded { padded_to: u64, folded: u64 },
    #[error("CLL log error: {0}")]
    Log(#[from] cll::log::Error),
}

/// How errors name a store-backed state's leaf source.
const LOG_SOURCE: &str = "the CLL entry log";

/// The substrate's errors, under this module's long-standing variants and
/// messages. A leaf mismatch is not converted here: only the caller knows
/// which `capsule_id` it checked, so it builds
/// [`CheckpointStateError::NodeStoreDivergedFromLedger`] itself.
impl From<SubstrateError> for CheckpointStateError {
    fn from(e: SubstrateError) -> Self {
        match e {
            SubstrateError::NodeStore(m) => Self::NodeStore(m),
            SubstrateError::Store(m) => Self::Store(m),
            SubstrateError::Mmr(m) => Self::Mmr(m),
            SubstrateError::Signer(m) => Self::Signer(m),
            SubstrateError::EmptyMmr => Self::EmptyMmr,
            SubstrateError::RollbackSize {
                current_size,
                prev_size,
            } => Self::RollbackSize {
                current_size,
                prev_size,
            },
            SubstrateError::RollbackRoot {
                prev_size,
                actual_root,
                recorded_root,
            } => Self::RollbackRoot {
                prev_size,
                actual_root,
                recorded_root,
            },
            SubstrateError::Log(e) => Self::Log(e),
            SubstrateError::StateAhead {
                stored_leaves,
                log_leaves,
            } => Self::NodeStoreAheadOfLedger {
                path: LOG_SOURCE.to_string(),
                stored_leaves,
                ledger_leaves: log_leaves,
            },
            other @ (SubstrateError::LeafMismatch { .. }
            | SubstrateError::CutBeyondLog { .. }
            | SubstrateError::StalePrepared { .. }
            | SubstrateError::StateInvalid(_)
            | SubstrateError::NoSigner { .. }
            | SubstrateError::NoCose(_)) => Self::Checkpoint(other.to_string()),
        }
    }
}

/// Appends padding records to the ledger this state indexes (Evidence Layer
/// -00 §12.1; see `crate::padding`). `CheckpointState` never writes
/// `capsules.jsonl` itself -- the ledger has one writer -- so the caller
/// hands it this hook, implemented over that one writer.
pub trait PaddingSink: Send {
    /// Under the ledger's writer lock, append padding records until its line
    /// count is a multiple of `bucket`; return that count. Appending nothing
    /// when it already is, so a retry or a restart never pads twice.
    fn pad_to_bucket(&self, bucket: u64) -> Result<u64, String>;
}

/// What [`CheckpointState::checkpoint_covering`] hands the push-a-bundle
/// sender: the signed checkpoint covering one leaf, that leaf's index, and
/// its inclusion proof against the checkpoint's `mmr_size`.
#[derive(Debug, Clone)]
pub struct Coverage {
    pub checkpoint: CheckpointRecord,
    pub leaf_index: u64,
    pub proof: InclusionProof,
    /// `true` when this call cut a new checkpoint, `false` when an existing
    /// one already covered the leaf (the coalescing case).
    pub cut_new: bool,
}

/// The wire JSON of an inclusion proof -- the exact field set
/// `scitt_cose.cll.InclusionProof.from_dict` reads.
pub fn inclusion_proof_json(proof: &InclusionProof) -> serde_json::Value {
    proof.to_wire_json()
}

/// Cadence/witness policy: the fields of the Python reference's
/// `capsule_emit.checkpoint.CheckpointConfig` this module acts on (age +
/// entry-count cadence; opt-in witness URLs).
#[derive(Debug, Clone)]
pub struct CheckpointCadenceConfig {
    pub cadence_entries: u64,
    pub cadence_seconds: u64,
    /// Witness registration is opt-in, always: empty means
    /// self-checkpointed only, no network.
    pub witness_urls: Vec<String>,
    /// `checkpoint_pad_bucket`: every checkpoint's leaf count
    /// (`mmr_leaf_count`, never `mmr_size`) is padded up to a multiple of
    /// this before it is cut, so two checkpoints reveal the record count
    /// between them only to within the bucket (Evidence Layer -00 §12.1).
    /// 0 turns padding off. Applies only when a [`PaddingSink`] is attached
    /// ([`CheckpointState::set_padding_sink`]) -- without one this state has
    /// no way to write the ledger and cuts at whatever size it has.
    pub pad_bucket: u64,
}

/// `checkpoint_pad_bucket`'s default.
pub const DEFAULT_PAD_BUCKET: u64 = 32;

impl Default for CheckpointCadenceConfig {
    /// 300 seconds (tighter than the Python reference's 900s default) and
    /// the reference `CheckpointConfig`'s `cadence_entries=100`.
    fn default() -> Self {
        Self {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: Vec::new(),
            pad_bucket: DEFAULT_PAD_BUCKET,
        }
    }
}

/// The clock leg's allowance for the tick that measures it. A backlog that
/// arrives between ticks is first seen (and its age clock started) by the
/// next tick, a little after that tick's scheduled instant; the tick one
/// interval later then measures an age just short of `cadence_seconds` and,
/// without this allowance, waits a whole further interval. 5% of the cadence,
/// at least one second.
fn tick_slack_seconds(cfg: &CheckpointCadenceConfig) -> f64 {
    (cfg.cadence_seconds as f64 * 0.05).max(1.0)
}

/// True once `entries_since_last` reaches `cfg.cadence_entries`, or
/// `seconds_since_last` reaches `cfg.cadence_seconds` -- whichever comes
/// first. The age leg only ever applies with at least one unwitnessed entry:
/// `entries_since_last == 0` is always `false`, regardless of age -- an idle
/// log stays silent, never a heartbeat. Byte-for-byte port of
/// `cll.checkpoint.emit.due_for_checkpoint`.
fn due_for_checkpoint(
    cfg: &CheckpointCadenceConfig,
    entries_since_last: u64,
    seconds_since_last: Option<f64>,
) -> bool {
    if entries_since_last == 0 {
        return false;
    }
    if entries_since_last >= cfg.cadence_entries {
        return true;
    }
    seconds_since_last.is_some_and(|s| s >= cfg.cadence_seconds as f64)
}

/// What `CheckpointState::load` found while opening the durable node store
/// and catching it up to `capsules.jsonl` -- surfaced so a caller can log a
/// recovered torn write or a from-scratch rebuild rather than have it
/// happen invisibly.
#[derive(Debug, Default)]
pub struct LoadReport {
    pub node_store: Option<OpenReport>,
    pub leaves_indexed_this_load: u64,
}

/// The checkpoint state over one `ledger_dir`: an MMR over its
/// `capsules.jsonl`, plus the periodic signed checkpoint and (optional)
/// witness registration. One instance per `ledger_dir`.
pub struct CheckpointState {
    source: Source,
    substrate: CllSubstrate,
    leaf_count: u64,
    /// `capsule_id` -> leaf index for every folded leaf (the last occurrence
    /// wins), so locating a pushed half is a lookup, not a file scan.
    leaf_index_by_id: HashMap<String, u64>,
    log_id: String,
    cfg: CheckpointCadenceConfig,
    entries_since_checkpoint: u64,
    /// Instant of the FIRST currently-unwitnessed entry, or `None` when the
    /// log is fully caught up. Not restored across a restart (a monotonic
    /// `Instant` cannot be persisted meaningfully) -- an on-disk backlog at
    /// load time is treated as pending-as-of-now.
    pending_since: Option<Instant>,
    /// `witness_urls` from the last checkpoint's own registration attempt
    /// that have not yet succeeded.
    pending_witness_urls: Vec<String>,
    /// The latest checkpoint was cut at push time (see
    /// [`CheckpointState::checkpoint_covering`]) and has not been offered to
    /// a witness yet. Witness registration stays on the clock: the next
    /// [`CheckpointState::tick`] registers the LATEST checkpoint of the
    /// window once, never one registration per turn.
    witness_deferred: bool,
    /// See [`PaddingSink`]; `None` cuts unpadded.
    padding: Option<Box<dyn PaddingSink>>,
    /// Whether `tick`, `reconnect` and a clock-leg cut deliver a store
    /// path's witness rows themselves (the default) or leave that to the
    /// caller's [`CheckpointState::take_witness_delivery`] round.
    inline_witness_delivery: bool,
    /// Set while a [`WitnessDelivery`] taken from this state is out; at most
    /// one is, so two passes never send to the same witness at once.
    witness_delivery_out: Arc<AtomicBool>,
}

/// Where a checkpoint state's leaves come from.
enum Source {
    /// `capsules.jsonl`, read incrementally by byte offset.
    Flat {
        capsules_path: PathBuf,
        /// Byte offset just past the last line folded into the MMR: `sync`
        /// reads only from here on, never the whole file again.
        consumed_bytes: u64,
        /// Byte offset where that last folded line starts -- re-read on every
        /// `sync` to catch a chain rewritten in place under the live state.
        last_line_start: u64,
    },
    /// A CLL backend's entry log, read incrementally by seq; the substrate
    /// keeps the MMR and checkpoints in the same backend's state, and every
    /// cut's witness delivery in its witness rows.
    Log {
        backend: Arc<dyn CheckpointLog>,
        /// Per configured witness, in `witness_urls` order: the sizes of its
        /// cuts not yet delivered, in chain order. Only the front is ever
        /// sent, so a cut reaches a witness only after its predecessor did.
        witness_queues: Vec<(String, VecDeque<u64>)>,
        /// Every witness with rows in this log or configured now, where a
        /// cut's COSE can be read back from.
        row_witness_ids: Vec<String>,
    },
}

/// Divergence guard: verify the
/// durable node store still commits to the SAME leaves `capsules.jsonl`
/// holds -- not just to the same COUNT of leaves. The count-only trust was
/// the hole the received-half backfill incident exposed: a migration rewrote
/// the chain (same length, different capsule_ids at the tail) under an
/// existing `mmr_nodes.dat`, the count-based sync saw "nothing new to fold",
/// and the next tick would have emitted a checkpoint whose root committed to
/// the PRE-migration leaves. Sibling of `NodeStoreAheadOfLedger`/the
/// Rollback guards: a hard, descriptive error, never a silent stale
/// commitment.
///
/// `full = true` checks every stored leaf against the chain (used once, at
/// `load` -- one 32-byte read + one leaf hash per entry, cheap for a local
/// ledger and the only chance to catch a mid-chain rewrite that preserves
/// the tail). `full = false` checks only the LAST stored leaf (used on
/// every `sync`, so the per-tick cost is one node read + one hash).
fn verify_stored_leaves_match_chain(
    substrate: &CllSubstrate,
    stored_leaf_count: u64,
    capsule_ids: &[String],
    full: bool,
) -> Result<(), CheckpointStateError> {
    if stored_leaf_count == 0 {
        return Ok(());
    }
    debug_assert!(stored_leaf_count as usize <= capsule_ids.len());
    let first = if full { 0 } else { stored_leaf_count - 1 };
    for leaf_index in first..stored_leaf_count {
        check_leaf(substrate, leaf_index, &capsule_ids[leaf_index as usize])?;
    }
    Ok(())
}

/// The substrate's leaf check, reported as the divergence error this module
/// has always raised for a chain rewritten under the node store.
fn check_leaf(
    substrate: &CllSubstrate,
    leaf_index: u64,
    capsule_id: &str,
) -> Result<(), CheckpointStateError> {
    // read_complete_lines already validated every id as RECORD_ID_LEN bytes
    // of hex; this cannot fail.
    let record_id =
        record_id_from_hex(capsule_id).expect("read_complete_lines validates capsule_id hex");
    match substrate.check_leaf(leaf_index, &record_id) {
        Err(SubstrateError::LeafMismatch {
            leaf_index,
            stored_leaf,
            expected_leaf,
        }) => Err(CheckpointStateError::NodeStoreDivergedFromLedger {
            leaf_index,
            capsule_id: capsule_id.to_string(),
            stored_leaf,
            expected_leaf,
        }),
        other => Ok(other?),
    }
}

impl CheckpointState {
    /// Load (or create) checkpoint state for `ledger_dir`: opens the durable
    /// node store at `<ledger_dir>/mmr_nodes.dat`, catches it up to
    /// `<ledger_dir>/capsules.jsonl` (hashing only leaves added since the
    /// store was last synced -- see the module doc), and resumes from
    /// `<ledger_dir>/checkpoints.jsonl`'s last line if present.
    pub fn load(
        ledger_dir: &Path,
        log_id: impl Into<String>,
        cfg: CheckpointCadenceConfig,
    ) -> Result<(Self, LoadReport), CheckpointStateError> {
        let capsules_path = ledger_dir.join("capsules.jsonl");
        let checkpoints_path = ledger_dir.join("checkpoints.jsonl");
        let node_store_path = ledger_dir.join("mmr_nodes.dat");

        let (mut substrate, open_report) = CllSubstrate::open(&node_store_path, &checkpoints_path)?;
        let stored_leaf_count = substrate.leaf_count()?;

        let lines = read_complete_lines(&capsules_path, 0, 0)?;
        let capsule_ids: Vec<String> = lines.iter().map(|l| l.capsule_id.clone()).collect();
        if stored_leaf_count > capsule_ids.len() as u64 {
            return Err(CheckpointStateError::NodeStoreAheadOfLedger {
                path: node_store_path.display().to_string(),
                stored_leaves: stored_leaf_count,
                ledger_leaves: capsule_ids.len() as u64,
            });
        }
        // Full prefix check, once per process start: every leaf the durable
        // store already holds must still be the chain's capsule_id at that
        // index (see verify_stored_leaves_match_chain's doc for the incident
        // this guards against).
        verify_stored_leaves_match_chain(&substrate, stored_leaf_count, &capsule_ids, true)?;

        let mut leaves_indexed_this_load = 0u64;
        for capsule_id in &capsule_ids[stored_leaf_count as usize..] {
            // read_complete_lines already validated every id as RECORD_ID_LEN
            // bytes of hex; this cannot fail.
            let record_id = record_id_from_hex(capsule_id)
                .expect("read_complete_lines validates capsule_id hex");
            substrate.append_leaf(&record_id)?;
            leaves_indexed_this_load += 1;
        }
        let leaf_count = capsule_ids.len() as u64;
        let leaf_index_by_id = capsule_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.clone(), i as u64))
            .collect();
        let (consumed_bytes, last_line_start) = lines.last().map_or((0, 0), |l| (l.end, l.start));

        // Receipts recorded after this checkpoint was written, merged only when
        // bound to it (see `WITNESS_BACKFILL_FILE`).
        if let Some(cp) = substrate.last_checkpoint().cloned() {
            let merged = effective_witnesses_with_cose(
                &cp,
                substrate.last_checkpoint_cose(),
                &read_witness_backfills(&checkpoints_path),
            );
            if let Some(witnesses) = substrate.last_checkpoint_witnesses_mut() {
                *witnesses = merged;
            }
        }
        let last_checkpoint_leaf_count = match substrate.last_checkpoint() {
            Some(cp) => cp.leaf_count()?,
            None => 0,
        };
        let entries_since_checkpoint = leaf_count.saturating_sub(last_checkpoint_leaf_count);

        let state = Self {
            source: Source::Flat {
                capsules_path,
                consumed_bytes,
                last_line_start,
            },
            substrate,
            leaf_count,
            leaf_index_by_id,
            log_id: log_id.into(),
            cfg,
            entries_since_checkpoint,
            pending_since: (entries_since_checkpoint > 0).then(Instant::now),
            pending_witness_urls: Vec::new(),
            witness_deferred: false,
            inline_witness_delivery: true,
            witness_delivery_out: Arc::new(AtomicBool::new(false)),
            padding: None,
        };
        let report = LoadReport {
            node_store: Some(open_report),
            leaves_indexed_this_load,
        };
        Ok((state, report))
    }

    /// Load checkpoint state kept in a CLL backend (`backend`'s entry log and
    /// checkpoint state, such as the log a store-backed
    /// [`crate::ledger::Ledger`] writes): folds every entry, checks each
    /// persisted MMR node against the entries and the stored checkpoint's COSE
    /// against the MMR at its size, and rebuilds the latest checkpoint record.
    /// Every later checkpoint is committed into the same backend, so any CLL
    /// reader (an Evidence Bundle producer) sees it.
    ///
    /// `signers` is used only here: the one whose key signed the stored
    /// checkpoint signs its rebuilt JSON record again (deterministic Ed25519,
    /// so the record is the one first cut). Later cuts sign with the signer
    /// passed to each call, as on the flat layout. After a key rotation pass
    /// the archived key too (`keys::rotate` keeps it); when none matches,
    /// loading fails.
    ///
    /// **Witnesses.** Each URL in `cfg.witness_urls` is a CLL `witness_id`,
    /// verbatim (a `scrapi+http(s)://` entry, which names a SCRAPI service,
    /// is keyed `scrapi:http(s)://` because `+` is not an identifier
    /// character, and its receipts are filed under that key), so it must be a valid CLL identifier (`[A-Za-z0-9._:/-]`, at
    /// most 191 bytes); one that is not is refused, naming it. Every cut gets
    /// a witness row per URL in the commit that persists it, and the clock
    /// legs deliver the rows to each witness in chain order (see
    /// [`Self::retry_pending_witnesses`]). The receipts live in those rows,
    /// never in a file.
    pub fn load_log(
        backend: Arc<dyn CheckpointLog>,
        log_id: impl Into<String>,
        mut cfg: CheckpointCadenceConfig,
        signers: &[&dyn CheckpointSigner],
    ) -> Result<(Self, LoadReport), CheckpointStateError> {
        // A `scrapi+` entry's rows are keyed `scrapi:`: `+` cannot key a row.
        for url in &mut cfg.witness_urls {
            if let Some(rest) = url.strip_prefix(SCRAPI_PREFIX) {
                *url = format!("{SCRAPI_ROW_PREFIX}{rest}");
            }
        }
        for (i, url) in cfg.witness_urls.iter().enumerate() {
            // Two rows with one key would make every cut's commit fail.
            if cfg.witness_urls[..i].contains(url) {
                return Err(CheckpointStateError::Checkpoint(format!(
                    "witness URL {url:?} is configured twice"
                )));
            }
            if cll::log::validate_identifier(url).is_err() {
                return Err(CheckpointStateError::Checkpoint(format!(
                    "witness URL {url:?} cannot key a CLL witness row: a witness_id is 1 to 191 \
                     bytes of [A-Za-z0-9._:/-]"
                )));
            }
        }
        if signers.is_empty() {
            return Err(CheckpointStateError::Signer(
                "load_log needs at least one signer".into(),
            ));
        }
        let log_id = log_id.into();
        let mut capsule_ids = Vec::new();
        let mut record_ids = Vec::new();
        loop {
            let page = backend.scan_entries(capsule_ids.len() as u64, MAX_SCAN_LIMIT)?;
            if page.is_empty() {
                break;
            }
            for entry in page {
                let id: crate::substrate::RecordId =
                    entry.value.as_slice().try_into().map_err(|_| {
                        CheckpointStateError::BadCapsuleId {
                            line: entry.seq as usize,
                            capsule_id: hex::encode(&entry.value),
                        }
                    })?;
                record_ids.push(id);
                capsule_ids.push(hex::encode(id));
            }
        }
        let (substrate, stored_leaves, rows) = CllSubstrate::open_log(
            backend.clone(),
            &log_id,
            &record_ids,
            signers,
            cfg.witness_urls.clone(),
        )
        .map_err(|e| match e {
            SubstrateError::LeafMismatch {
                leaf_index,
                stored_leaf,
                expected_leaf,
            } => CheckpointStateError::NodeStoreDivergedFromLedger {
                leaf_index,
                capsule_id: capsule_ids[leaf_index as usize].clone(),
                stored_leaf,
                expected_leaf,
            },
            other => other.into(),
        })?;
        let leaf_count = capsule_ids.len() as u64;
        let last_checkpoint_leaf_count = match substrate.last_checkpoint() {
            Some(cp) => cp.leaf_count()?,
            None => 0,
        };
        let entries_since_checkpoint = leaf_count.saturating_sub(last_checkpoint_leaf_count);
        let witness_queues = cfg
            .witness_urls
            .iter()
            .map(|url| (url.clone(), undelivered(&rows, url)))
            .collect();
        let mut row_witness_ids = cfg.witness_urls.clone();
        for row in &rows {
            if !row_witness_ids.contains(&row.witness_id) {
                row_witness_ids.push(row.witness_id.clone());
            }
        }
        let mut state = Self {
            source: Source::Log {
                backend,
                witness_queues,
                row_witness_ids,
            },
            substrate,
            leaf_count,
            leaf_index_by_id: capsule_ids
                .into_iter()
                .enumerate()
                .map(|(i, id)| (id, i as u64))
                .collect(),
            log_id,
            cfg,
            entries_since_checkpoint,
            pending_since: (entries_since_checkpoint > 0).then(Instant::now),
            pending_witness_urls: Vec::new(),
            witness_deferred: false,
            inline_witness_delivery: true,
            witness_delivery_out: Arc::new(AtomicBool::new(false)),
            padding: None,
        };
        state.refresh_latest_witnesses();
        let report = LoadReport {
            node_store: None,
            leaves_indexed_this_load: leaf_count - stored_leaves,
        };
        Ok((state, report))
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Attach the ledger's padding hook: from now on every checkpoint this
    /// state cuts is padded to `cfg.pad_bucket` first (see [`PaddingSink`]).
    pub fn set_padding_sink(&mut self, sink: Box<dyn PaddingSink>) {
        self.padding = Some(sink);
    }

    /// The leaf count the next checkpoint is cut at. With padding on: pad
    /// the ledger to the bucket through the sink, fold what it wrote, and
    /// return the padded count -- the checkpoint is cut at EXACTLY that
    /// count, so a real record the ledger's writer appends between the
    /// padding and the cut (it holds its own lock, not this one) waits for
    /// the next checkpoint instead of knocking this one off the boundary.
    /// With padding off: every leaf folded so far.
    fn cut_leaf_count(&mut self) -> Result<u64, CheckpointStateError> {
        let bucket = self.cfg.pad_bucket;
        let Some(sink) = self.padding.as_ref().filter(|_| bucket > 0) else {
            return Ok(self.leaf_count);
        };
        let padded_to = sink
            .pad_to_bucket(bucket)
            .map_err(CheckpointStateError::Padding)?;
        self.sync()?;
        if self.leaf_count < padded_to {
            return Err(CheckpointStateError::PaddingNotFolded {
                padded_to,
                folded: self.leaf_count,
            });
        }
        Ok(padded_to)
    }

    pub fn last_checkpoint(&self) -> Option<&CheckpointRecord> {
        self.substrate.last_checkpoint()
    }

    /// Fold any `capsules.jsonl` lines not yet indexed into the MMR.
    /// Idempotent -- safe to call with nothing new to add. Reads only the NEW tail
    /// (from `consumed_bytes`) and re-hashes only new leaves -- O(new lines),
    /// never a re-parse of the whole ledger, since the push path calls this
    /// on every push.
    ///
    /// Divergence guards, per call: a file shorter than what was folded is
    /// `NodeStoreAheadOfLedger` (soft on `tick`, as before), and the last
    /// folded line is re-read and must still name the last stored leaf --
    /// a chain rewritten in place is `NodeStoreDivergedFromLedger` (`load`
    /// does the full prefix check). Only newline-terminated lines are
    /// folded: a line still being written is picked up by a later call.
    fn sync(&mut self) -> Result<u64, CheckpointStateError> {
        if let Source::Log { backend, .. } = &self.source {
            let backend = backend.clone();
            return self.sync_log(backend.as_ref());
        }
        let Source::Flat {
            capsules_path,
            consumed_bytes,
            ..
        } = &self.source
        else {
            unreachable!("the log source returned above");
        };
        let file_len = match std::fs::metadata(capsules_path) {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
            Err(err) => return Err(err.into()),
        };
        if file_len < *consumed_bytes {
            return Err(self.ahead_of_ledger());
        }
        if self.leaf_count > 0 {
            self.check_last_folded_line()?;
        }
        let Source::Flat {
            capsules_path,
            consumed_bytes,
            last_line_start,
        } = &mut self.source
        else {
            unreachable!("the log source returned above");
        };
        let lines = read_complete_lines(capsules_path, *consumed_bytes, self.leaf_count as usize)?;
        let mut added = 0u64;
        for line in lines {
            // read_complete_lines already validated every id as RECORD_ID_LEN
            // bytes of hex; this cannot fail.
            let record_id = record_id_from_hex(&line.capsule_id)
                .expect("read_complete_lines validates capsule_id hex");
            self.substrate.append_leaf(&record_id)?;
            self.leaf_index_by_id
                .insert(line.capsule_id, self.leaf_count + added);
            *consumed_bytes = line.end;
            *last_line_start = line.start;
            added += 1;
        }
        self.leaf_count += added;
        self.note_pending(added);
        Ok(added)
    }

    /// [`Self::sync`] over a CLL entry log: the last folded entry must still
    /// name the last stored leaf (a missing one reads as the log being short,
    /// soft on tick), then entries past it are folded, by seq.
    fn sync_log(&mut self, backend: &dyn CheckpointLog) -> Result<u64, CheckpointStateError> {
        if self.leaf_count > 0 {
            let last = backend
                .scan_entries(self.leaf_count - 1, 1)?
                .into_iter()
                .next()
                .filter(|e| e.seq == self.leaf_count)
                .ok_or_else(|| self.ahead_of_ledger())?;
            check_leaf(
                &self.substrate,
                self.leaf_count - 1,
                &hex::encode(&last.value),
            )?;
        }
        // The cursor advances with each folded leaf, so a scan that fails
        // partway leaves the state consistent and a retry resumes after the
        // last folded entry.
        let mut added = 0u64;
        loop {
            let page = backend.scan_entries(self.leaf_count, MAX_SCAN_LIMIT)?;
            if page.is_empty() {
                break;
            }
            for entry in page {
                let capsule_id = hex::encode(&entry.value);
                let record_id = record_id_from_hex(&capsule_id).ok_or_else(|| {
                    CheckpointStateError::BadCapsuleId {
                        line: entry.seq as usize,
                        capsule_id: capsule_id.clone(),
                    }
                })?;
                self.substrate.append_leaf(&record_id)?;
                self.leaf_index_by_id.insert(capsule_id, self.leaf_count);
                self.leaf_count += 1;
                self.note_pending(1);
                added += 1;
            }
        }
        Ok(added)
    }

    fn ahead_of_ledger(&self) -> CheckpointStateError {
        let path = match &self.source {
            Source::Flat { capsules_path, .. } => capsules_path.display().to_string(),
            Source::Log { .. } => LOG_SOURCE.to_string(),
        };
        CheckpointStateError::NodeStoreAheadOfLedger {
            path,
            stored_leaves: self.leaf_count,
            ledger_leaves: self.leaf_count.saturating_sub(1),
        }
    }

    /// The per-sync divergence check: the line at `last_line_start` must
    /// still be a complete line naming the last stored leaf. A missing or
    /// torn line there reads as the ledger being short (soft on tick); a
    /// different capsule_id is a rewritten chain (hard).
    fn check_last_folded_line(&mut self) -> Result<(), CheckpointStateError> {
        let leaf_index = self.leaf_count - 1;
        let Source::Flat {
            capsules_path,
            last_line_start,
            ..
        } = &self.source
        else {
            return Ok(());
        };
        let line =
            read_complete_lines_limit(capsules_path, *last_line_start, leaf_index as usize, 1)?
                .into_iter()
                .next()
                .ok_or_else(|| self.ahead_of_ledger())?;
        check_leaf(&self.substrate, leaf_index, &line.capsule_id)?;
        // Same leaf; if the line's bytes changed length, resume after it.
        if let Source::Flat { consumed_bytes, .. } = &mut self.source {
            *consumed_bytes = line.end;
        }
        Ok(())
    }

    /// Checkpoint at push: return a signed checkpoint covering `capsule_id`
    /// plus that leaf's inclusion proof, cutting a new checkpoint only when
    /// the latest one does not already cover it (a burst of pushes shares
    /// one checkpoint; the caller paces cuts). A cut here is LOCAL ONLY: it is signed and
    /// persisted to `checkpoints.jsonl` exactly like a clock checkpoint, but
    /// never registered with a witness -- the next [`Self::tick`] registers
    /// the latest checkpoint of the window instead.
    pub fn checkpoint_covering(
        &mut self,
        capsule_id: &str,
        signer: &dyn CheckpointSigner,
        anchor: &AnchorClient,
    ) -> Result<Coverage, CheckpointStateError> {
        if let Some(coverage) = self.existing_coverage(capsule_id)? {
            return Ok(coverage);
        }
        self.checkpoint_now(signer, anchor, false)?;
        self.witness_deferred = true;
        let mut coverage = self
            .existing_coverage(capsule_id)?
            .expect("the checkpoint just cut covers every leaf synced before it");
        coverage.cut_new = true;
        Ok(coverage)
    }

    /// The coverage the LATEST checkpoint already gives `capsule_id`, or
    /// `None` when that leaf is newer than it (or there is no checkpoint
    /// yet). Never cuts -- the pacing caller checks this first, so a burst
    /// waits for one cut instead of cutting per push.
    pub fn existing_coverage(
        &mut self,
        capsule_id: &str,
    ) -> Result<Option<Coverage>, CheckpointStateError> {
        self.sync()?;
        let leaf_index = *self.leaf_index_by_id.get(capsule_id).ok_or_else(|| {
            CheckpointStateError::CapsuleNotInLedger {
                capsule_id: capsule_id.to_string(),
            }
        })?;
        let Some(checkpoint) = self.substrate.last_checkpoint().cloned() else {
            return Ok(None);
        };
        if leaf_index >= checkpoint.leaf_count()? {
            return Ok(None);
        }
        let proof = self
            .substrate
            .inclusion_at(leaf_index, checkpoint.mmr_size)?;
        Ok(Some(Coverage {
            checkpoint,
            leaf_index,
            proof,
            cut_new: false,
        }))
    }

    fn note_pending(&mut self, added: u64) {
        self.entries_since_checkpoint += added;
        if self.entries_since_checkpoint > 0 && self.pending_since.is_none() {
            self.pending_since = Some(Instant::now());
        }
    }

    /// The ~5-minute clock leg, called by the background cadence task on its
    /// interval (never on the serving path). Checkpoints if either cadence
    /// leg is due; otherwise retries any witness registration left pending
    /// by a prior outage.
    ///
    /// **`NodeStoreAheadOfLedger` is retryable-soft HERE, and only here.**
    /// The cadence task reads `capsules.jsonl` with no lock shared with the
    /// writer's `Ledger::append`, so a tick racing an in-flight append can
    /// observe a transiently-short chain (a torn tail the reader tolerates by
    /// dropping the partial line) and momentarily see the durable node store
    /// "ahead" of the file. That is a read artifact, not divergence -- the
    /// next tick re-reads the settled file and recovers -- so this leg logs
    /// and returns `Ok(None)` (retry next tick) instead of wedging the
    /// cadence on a sticky error. It stays a HARD error on [`Self::load`]
    /// (an ahead-state that persists across a process start is a really
    /// truncated ledger, never a torn read), and
    /// [`CheckpointStateError::NodeStoreDivergedFromLedger`] stays hard
    /// everywhere -- a rewritten chain must never be soft-retried into a
    /// stale commitment.
    pub fn tick(
        &mut self,
        signer: &dyn CheckpointSigner,
        anchor: &AnchorClient,
    ) -> Result<Option<CheckpointRecord>, CheckpointStateError> {
        match self.sync() {
            Ok(_) => {}
            Err(err @ CheckpointStateError::NodeStoreAheadOfLedger { .. }) => {
                eprintln!(
                    "[checkpoint] transiently-short capsules.jsonl read on tick ({err}) -- \
                     treating as a torn-tail read racing an append, retrying next tick"
                );
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
        let seconds_since = self
            .pending_since
            .map(|t| t.elapsed().as_secs_f64() + tick_slack_seconds(&self.cfg));
        if due_for_checkpoint(&self.cfg, self.entries_since_checkpoint, seconds_since) {
            return Ok(Some(self.checkpoint_now(signer, anchor, true)?));
        }
        if matches!(self.source, Source::Flat { .. }) {
            self.offer_deferred_to_witnesses();
        }
        self.retry_inline(anchor);
        Ok(None)
    }

    /// The clock leg of push-time checkpoints: a checkpoint cut at push was
    /// never offered to a witness, so the tick offers the LATEST one once
    /// (older push cuts in the window are covered by it through the
    /// prev_size/prev_root chain and its consistency proof). No-op when
    /// witnessing is off.
    fn offer_deferred_to_witnesses(&mut self) {
        if !self.witness_deferred {
            return;
        }
        self.witness_deferred = false;
        if self.pending_witness_urls.is_empty() {
            self.pending_witness_urls = self.cfg.witness_urls.clone();
        }
    }

    /// Latest-checkpoint-on-reconnect: commit everything accrued since the
    /// last witnessed checkpoint in ONE checkpoint, ignoring cadence. Call
    /// once at startup. Mirrors `CheckpointState.reconnect`.
    pub fn reconnect(
        &mut self,
        signer: &dyn CheckpointSigner,
        anchor: &AnchorClient,
    ) -> Result<Option<CheckpointRecord>, CheckpointStateError> {
        self.sync()?;
        if self.leaf_count == 0 {
            return Ok(None);
        }
        if let Some(last) = self.substrate.last_checkpoint() {
            let last_leaf_count = last.leaf_count()?;
            if self.leaf_count <= last_leaf_count {
                self.retry_inline(anchor);
                return Ok(None);
            }
        }
        Ok(Some(self.checkpoint_now(signer, anchor, true)?))
    }

    /// On-shutdown flush: anchor any uncommitted backlog so the final
    /// interval isn't lost between the last tick and process exit. Same
    /// self-healing semantics as `reconnect`.
    pub fn checkpoint_on_shutdown(
        &mut self,
        signer: &dyn CheckpointSigner,
        anchor: &AnchorClient,
    ) -> Result<Option<CheckpointRecord>, CheckpointStateError> {
        self.reconnect(signer, anchor)
    }

    /// [`Self::retry_pending_witnesses`] for the legs that run it on their
    /// own; a store path whose caller drives delivery itself (see
    /// [`Self::set_inline_witness_delivery`]) is left alone.
    fn retry_inline(&mut self, anchor: &AnchorClient) -> bool {
        if matches!(self.source, Source::Log { .. }) && !self.inline_witness_delivery {
            return false;
        }
        self.retry_pending_witnesses(anchor)
    }

    /// Choose who delivers a store path's witness rows (default `true`).
    ///
    /// With `true`, `tick`, `reconnect` and a clock-leg cut send them inside
    /// the call, so the HTTP round trip (up to the witness client's 30 s
    /// request timeout per send) runs while the caller holds this state.
    /// With `false` they only record the rows; the caller runs
    /// [`Self::take_witness_delivery`], [`WitnessDelivery::run`] and
    /// [`Self::finish_witness_delivery`] around its own lock, so serving never
    /// waits on a witness. A cut then returns without receipts and
    /// `checkpoint_on_shutdown` delivers nothing: the caller runs one last
    /// round itself. [`Self::retry_pending_witnesses`] still delivers inline
    /// when called. No effect on a state that registers from
    /// `checkpoints.jsonl`.
    pub fn set_inline_witness_delivery(&mut self, inline: bool) {
        self.inline_witness_delivery = inline;
    }

    /// Take one delivery pass out of the state (store path): what to send is
    /// read under the caller's lock, [`WitnessDelivery::run`] sends it with no
    /// lock, and [`Self::finish_witness_delivery`] records the outcome under a
    /// short re-lock. `None` when there is nothing queued, the state is not
    /// store-backed, or another pass is out. Delivery keeps its semantics:
    /// each witness is sent its oldest undelivered cut only after its
    /// predecessor was accepted, stops at its first failure, and a failed row
    /// stays due; each outcome is a compare-and-set on the row, so a pass
    /// that lost a race stops instead of overwriting.
    pub fn take_witness_delivery(&mut self) -> Option<WitnessDelivery> {
        let Source::Log {
            backend,
            witness_queues,
            row_witness_ids,
        } = &self.source
        else {
            return None;
        };
        if witness_queues.iter().all(|(_, q)| q.is_empty()) {
            return None;
        }
        if self
            .witness_delivery_out
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        Some(WitnessDelivery {
            backend: backend.clone(),
            queues: witness_queues.clone(),
            started_with: witness_queues.iter().map(|(_, q)| q.len()).collect(),
            cadence_seconds: self.cfg.cadence_seconds,
            latest: self.substrate.last_checkpoint().cloned(),
            all_witness_ids: row_witness_ids.clone(),
            recorded: false,
            out: self.witness_delivery_out.clone(),
        })
    }

    /// Record a pass run by [`WitnessDelivery::run`]: drop the queue entries
    /// it consumed (cuts made meanwhile sit behind them and stay queued) and
    /// refresh the latest checkpoint's witnesses from the rows. Returns whether
    /// any receipt was recorded. A pass dropped without this leaves the queues
    /// as they were; the next pass skips the rows that already hold a receipt.
    pub fn finish_witness_delivery(&mut self, delivery: WitnessDelivery) -> bool {
        if !Arc::ptr_eq(&delivery.out, &self.witness_delivery_out) {
            eprintln!("[checkpoint] ignoring a witness delivery taken from another state");
            return false;
        }
        if let Source::Log { witness_queues, .. } = &mut self.source {
            for (i, (id, queue)) in witness_queues.iter_mut().enumerate() {
                let (taken_id, left) = &delivery.queues[i];
                debug_assert_eq!(id, taken_id, "witness queues keep their order");
                // `run` only ever pops the front, and a cut made meanwhile is
                // pushed at the back, so the live queue is the taken one's
                // consumed prefix, its remainder, then the newer cuts.
                let consumed = delivery.started_with[i] - left.len();
                debug_assert!(queue.len() >= consumed);
                queue.drain(..consumed.min(queue.len()));
            }
        }
        self.refresh_latest_witnesses();
        delivery.recorded
    }

    /// `register`: offer the new checkpoint to the configured witnesses now
    /// (the clock legs) or not (a push-time cut -- see
    /// [`Self::checkpoint_covering`]).
    fn checkpoint_now(
        &mut self,
        signer: &dyn CheckpointSigner,
        _anchor: &AnchorClient,
        register: bool,
    ) -> Result<CheckpointRecord, CheckpointStateError> {
        let cut_leaves = self.cut_leaf_count()?;
        let mut prepared = self.substrate.prepare_checkpoint(
            cut_leaves,
            &self.log_id,
            &crate::timestamp::utc_now_minute(),
            signer,
        )?;
        // The COSE-wire form is best-effort: a build failure never blocks the
        // JSON checkpoint from being signed and persisted, it only means this
        // checkpoint stays self-attested (no witness registration possible
        // without the wire form).
        if let Some(err) = prepared.cose_error() {
            eprintln!(
                "[checkpoint] COSE-wire checkpoint serialization failed (staying JSON-only, \
                 self-attested): {err}"
            );
        }

        // On the store path the cut's witness rows are written with it, and
        // delivered after it (below); the flat path registers first, so the
        // receipts go into the checkpoint's own line.
        if register && matches!(self.source, Source::Flat { .. }) {
            let ts_urls = self.cfg.witness_urls.clone();
            let cose = prepared.cose().map(<[u8]>::to_vec);
            let still_pending = register_with(
                &mut prepared.checkpoint,
                cose.as_deref(),
                &ts_urls,
                &self.checkpoints_path(),
            );
            self.pending_witness_urls = still_pending;
            self.witness_deferred = false;
        }

        let cp = self.substrate.commit_checkpoint(prepared)?;
        // Leaves folded past the cut (a record that landed between the
        // padding and the cut) are the next checkpoint's backlog.
        self.entries_since_checkpoint = self.leaf_count - cut_leaves;
        if self.entries_since_checkpoint == 0 {
            self.pending_since = None;
        }
        if let Source::Log { witness_queues, .. } = &mut self.source {
            for (_, queue) in witness_queues.iter_mut() {
                queue.push_back(cp.mmr_size);
            }
            if register {
                if self.inline_witness_delivery {
                    self.deliver_witness_rows();
                }
                return Ok(self
                    .substrate
                    .last_checkpoint()
                    .cloned()
                    .expect("a checkpoint was just committed"));
            }
        }
        Ok(cp)
    }

    /// `checkpoints.jsonl`, next to `capsules.jsonl`. Witness registration
    /// reads it to recognize this log's own checkpoints. A state kept in a CLL
    /// backend has no such file and delivers from its witness rows instead,
    /// so it gets an empty path nothing reads.
    fn checkpoints_path(&self) -> PathBuf {
        match &self.source {
            Source::Flat { capsules_path, .. } => capsules_path.with_file_name("checkpoints.jsonl"),
            Source::Log { .. } => PathBuf::new(),
        }
    }

    /// Retry registering the last checkpoint with whichever witness URLs are
    /// still pending from its original attempt -- called even when nothing
    /// new has landed, so a registration failure never stays unwitnessed
    /// forever just because the node goes idle right after. No-op when
    /// there is no checkpoint yet or nothing pending.
    ///
    /// `anchor` is not used to register: each configured witness URL is
    /// reached through its own client, so a registration never goes to a
    /// witness other than the one it is filed under. The parameter is kept
    /// so callers do not change.
    ///
    /// On a state kept in a CLL backend ([`Self::load_log`]) this is one
    /// delivery pass over the witness rows instead: each witness is sent its
    /// oldest undelivered cut, then the next, stopping at its first failure,
    /// so a witness only ever sees a cut whose predecessor it accepted. The
    /// result is whether any receipt was recorded.
    ///
    /// This runs the whole pass, network included, inside `&mut self`, so a
    /// caller that keeps the state behind a lock holds it for the round
    /// trip. [`Self::take_witness_delivery`] is the split form. A pass is
    /// skipped (returns false) while one taken from this state is out.
    pub fn retry_pending_witnesses(&mut self, _anchor: &AnchorClient) -> bool {
        if matches!(self.source, Source::Log { .. }) {
            return self.deliver_witness_rows();
        }
        if self.pending_witness_urls.is_empty() {
            return false;
        }
        let Some(mut cp) = self.substrate.last_checkpoint().cloned() else {
            return false;
        };
        let ts_urls = std::mem::take(&mut self.pending_witness_urls);
        let before = cp.witnesses.len();
        let cose = self.substrate.last_checkpoint_cose().map(<[u8]>::to_vec);
        let still_pending =
            register_with(&mut cp, cose.as_deref(), &ts_urls, &self.checkpoints_path());
        self.pending_witness_urls = still_pending;
        let added = cp.witnesses.len() > before;
        // `checkpoints.jsonl` already holds this checkpoint without these
        // receipts; record them beside it so a reader (and a restart) sees
        // them. Best-effort, like registration itself.
        for witness in &cp.witnesses[before..] {
            let backfill = WitnessBackfill {
                mmr_size: cp.mmr_size,
                root: cp.root.clone(),
                witness: witness.clone(),
            };
            if let Err(err) = append_witness_backfill(&self.checkpoints_path(), &backfill) {
                eprintln!(
                    "[checkpoint] could not record the receipt from {} for checkpoint {}: {err}",
                    witness.ts_url, cp.mmr_size
                );
            }
        }
        if let Some(witnesses) = self.substrate.last_checkpoint_witnesses_mut() {
            *witnesses = cp.witnesses;
        }
        added
    }
}

/// The `last_error` prefix of a witness row this state closed because the
/// witness already holds a later (or the same) checkpoint of this log's own
/// chain: closed without a receipt, and, unlike any other permanent row, it
/// releases the witness's next cut.
const WITNESS_AHEAD: &str = "witness-ahead: accepted size ";

/// Whether `row` was closed as [`WITNESS_AHEAD`].
fn is_witness_ahead(row: &WitnessState) -> bool {
    row.permanent
        && row
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with(WITNESS_AHEAD))
}

/// The checkpoint a witness row carries, decoded from its COSE bytes.
fn row_checkpoint(row: &WitnessState) -> Option<cll::checkpoint::DecodedCheckpointCose> {
    cll::checkpoint::verify_checkpoint_cose_offline(&row.checkpoint).decoded
}

/// `witness_id`'s undelivered cuts, in chain order: its rows past the last
/// one closed (with a receipt, or as [`WITNESS_AHEAD`]), plus any row that
/// holds it (permanent for another reason, such as one another runner wrote)
/// wherever it is, so that hold survives a restart. Sizes grow along the chain, so size
/// order is chain order.
fn undelivered(rows: &[WitnessState], witness_id: &str) -> VecDeque<u64> {
    let own = || rows.iter().filter(|row| row.witness_id == witness_id);
    let closed = own()
        .filter(|row| row.receipt.is_some() || is_witness_ahead(row))
        .map(|row| row.checkpoint_size)
        .max()
        .unwrap_or(0);
    let holds =
        |row: &WitnessState| row.permanent && row.receipt.is_none() && !is_witness_ahead(row);
    let mut sizes: Vec<u64> = own()
        .filter(|row| row.checkpoint_size > closed || holds(row))
        .map(|row| row.checkpoint_size)
        .collect();
    sizes.sort_unstable();
    sizes.into()
}

/// `why`, cut to what a witness row's `last_error` holds.
fn row_error(why: &str) -> String {
    let mut end = why.len().min(MAX_REASON_BYTES);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    why[..end].to_string()
}

/// `receipt` as a witness row's receipt. Kept as the witness returned it, like
/// the flat path's inline receipt: one whose `entry_hash` is not bound to the
/// row's checkpoint (see [`WITNESS_BACKFILL_FILE`]) is kept with a warning.
/// The CLL client has already refused what a row cannot hold (a receipt that
/// is not canonical base64, an empty or oversized one, a bad `entry_hash` or
/// position), as [`SubmitError::Rejected`]: an ordinary failed attempt, which
/// leaves the row due and is retried with the cadence.
fn receipt_for(row: &WitnessState, receipt: &Receipt) -> WitnessReceiptState {
    use sha2::{Digest, Sha256};
    let hash = &receipt.entry_hash;
    let size = row.checkpoint_size;
    let bound = if scrapi_base(&row.witness_id).is_some() {
        Some(bound_scrapi_entry_hash(&row.checkpoint))
    } else {
        row_checkpoint(row).and_then(|cp| {
            let digest = hex::decode(cp.to_checkpoint_record().digest()).ok()?;
            Some(hex::encode(Sha256::digest(digest)))
        })
    };
    if bound.as_deref() != Some(hash.as_str()) {
        eprintln!(
            "[checkpoint] the receipt from {} for size {size} has an entry_hash not bound to \
             that checkpoint; it is kept as returned",
            row.witness_id
        );
    }
    WitnessReceiptState {
        bytes: receipt.bytes.clone(),
        entry_hash: Some(hash.clone()),
        // A SCRAPI receipt has no scheme (empty): a row holds none for it, not
        // an empty one, which the store refuses.
        entry_hash_scheme: Some(receipt.entry_hash_scheme.clone()).filter(|s| !s.is_empty()),
        leaf_index: Some(receipt.leaf_index),
        tree_size: Some(receipt.tree_size),
    }
}

/// `receipt` as the checkpoint record's witness entry for `ts_url`.
fn witness_from_receipt(ts_url: &str, receipt: &Receipt) -> CheckpointWitness {
    use base64::Engine;
    CheckpointWitness {
        ts_url: ts_url.to_string(),
        entry_hash: receipt.entry_hash.clone(),
        receipt_b64: base64::engine::general_purpose::STANDARD.encode(&receipt.bytes),
        leaf_index: receipt.leaf_index,
        tree_size: receipt.tree_size,
        is_stub: false,
    }
}

/// A row's receipt as the checkpoint record's witness entry: the same value
/// the flat path records for that response. `None` for a row with no
/// receipt. Public for stores that keep their own checkpoint history beside
/// the log's witness rows.
pub fn witness_from_row(row: &WitnessState) -> Option<CheckpointWitness> {
    use base64::Engine;
    let receipt = row.receipt.as_ref()?;
    Some(CheckpointWitness {
        ts_url: row.witness_id.clone(),
        entry_hash: receipt.entry_hash.clone().unwrap_or_default(),
        receipt_b64: base64::engine::general_purpose::STANDARD.encode(&receipt.bytes),
        leaf_index: receipt.leaf_index.unwrap_or_default(),
        tree_size: receipt.tree_size.unwrap_or_default(),
        is_stub: false,
    })
}

/// One witness delivery pass taken out of a [`CheckpointState`] (see
/// [`CheckpointState::take_witness_delivery`]): it owns what it needs, so
/// [`Self::run`] needs no lock on the state. Pass it back to
/// [`CheckpointState::finish_witness_delivery`]; dropping it instead frees the
/// state for the next pass and loses nothing, since a row that holds a receipt
/// is skipped.
pub struct WitnessDelivery {
    backend: Arc<dyn CheckpointLog>,
    /// Per witness, its queue as taken; `run` pops what it delivers or closes.
    queues: Vec<(String, VecDeque<u64>)>,
    started_with: Vec<usize>,
    cadence_seconds: u64,
    latest: Option<CheckpointRecord>,
    all_witness_ids: Vec<String>,
    recorded: bool,
    out: Arc<AtomicBool>,
}

impl WitnessDelivery {
    /// Send each witness its queued cuts and record the outcomes on the
    /// witness rows. Blocks for the network, so call it with no lock held.
    pub fn run(&mut self) {
        let Self {
            backend,
            queues,
            cadence_seconds,
            latest,
            all_witness_ids,
            recorded,
            ..
        } = self;
        for (witness_id, queue) in queues.iter_mut() {
            let delivery = RowDelivery {
                backend: backend.as_ref(),
                witness_id,
                client: match client_for(witness_id) {
                    Ok(client) => client,
                    Err(why) => {
                        eprintln!("[checkpoint] cannot reach witness {witness_id}: {why}");
                        continue;
                    }
                },
                cadence_seconds: *cadence_seconds,
                latest: latest.as_ref(),
                all_witness_ids,
            };
            *recorded |= delivery.run(queue);
        }
    }
}

impl Drop for WitnessDelivery {
    fn drop(&mut self) {
        self.out.store(false, Ordering::Release);
    }
}

/// Delivers one witness's rows (see [`CheckpointState::retry_pending_witnesses`]).
struct RowDelivery<'a> {
    backend: &'a dyn CheckpointLog,
    witness_id: &'a str,
    client: WitnessClient,
    cadence_seconds: u64,
    /// The latest checkpoint, which a 409 may name.
    latest: Option<&'a CheckpointRecord>,
    /// Every witness with rows in this log, configured or not: a cut's COSE
    /// is the same in each one's row, so a cut this witness has no row for
    /// (it was not configured then) is read from another's. Only configured
    /// witnesses are ever sent anything.
    all_witness_ids: &'a [String],
}

impl RowDelivery<'_> {
    /// Send the front of `queue`, then the next, until one fails. Returns
    /// whether any receipt was recorded.
    fn run(&self, queue: &mut VecDeque<u64>) -> bool {
        let id = self.witness_id;
        let mut recorded = false;
        let mut caught_up = false;
        while let Some(&size) = queue.front() {
            let row = match self.backend.get_witness(id, size) {
                Ok(Some(row)) => row,
                Ok(None) => {
                    eprintln!("[checkpoint] no witness row for {id} at size {size}; skipping it");
                    queue.pop_front();
                    continue;
                }
                Err(err) => {
                    eprintln!(
                        "[checkpoint] reading the witness row for {id} at size {size}: {err}"
                    );
                    return recorded;
                }
            };
            if row.receipt.is_some() || is_witness_ahead(&row) {
                queue.pop_front();
                continue;
            }
            if row.permanent {
                eprintln!(
                    "[checkpoint] witness {id} is stuck at size {size} ({}); holding its later \
                     checkpoints",
                    row.last_error.as_deref().unwrap_or("permanent")
                );
                return recorded;
            }
            match self.client.submit(&row.checkpoint) {
                Ok(resp) => {
                    if !self.commit(&row, Some(receipt_for(&row, &resp)), false, None) {
                        return recorded;
                    }
                    queue.pop_front();
                    recorded = true;
                }
                Err(err) => match continuity_refusal(&err) {
                    Some((accepted, root)) if accepted >= size => {
                        if !self.holds(accepted, &root) {
                            self.fail(
                                &row,
                                &format!(
                                    "{id} holds a checkpoint at size {accepted} with root {root}, \
                                     which this log does not hold (a fork, or a log restarted \
                                     under a reused log id: a node that lost its local state \
                                     must start a new log id)"
                                ),
                            );
                            return recorded;
                        }
                        eprintln!(
                            "[checkpoint] {id} already accepted this log's checkpoint at size \
                             {accepted}, at or past {size}; closing its rows up to there"
                        );
                        if !self.close_ahead(queue, accepted) {
                            return recorded;
                        }
                    }
                    Some((accepted, root)) if !caught_up => {
                        caught_up = true;
                        match self.catch_up(&row, accepted, &root) {
                            Ok(sent) => eprintln!(
                                "[checkpoint] caught {id} up from size {accepted} with {sent} \
                                 earlier checkpoint(s); resending size {size}"
                            ),
                            Err(why) => {
                                self.fail(
                                    &row,
                                    &format!("could not catch {id} up from size {accepted}: {why}"),
                                );
                                return recorded;
                            }
                        }
                    }
                    _ => {
                        self.fail(&row, &err.to_string());
                        return recorded;
                    }
                },
            }
        }
        recorded
    }

    /// Replace `row` with one more attempt. False (logged) when the row
    /// moved under this state: the pass stops for this witness.
    fn commit(
        &self,
        row: &WitnessState,
        receipt: Option<WitnessReceiptState>,
        permanent: bool,
        last_error: Option<String>,
    ) -> bool {
        let next_attempt_at = if receipt.is_none() && !permanent {
            Timestamp::from_unix_millis(
                Timestamp::now()
                    .unix_millis()
                    .saturating_add((self.cadence_seconds as i64).saturating_mul(1000)),
            )
        } else {
            row.next_attempt_at
        };
        let next = WitnessState {
            attempts: row.attempts.saturating_add(1),
            next_attempt_at,
            receipt,
            permanent,
            last_error,
            ..row.clone()
        };
        match self.backend.commit_witness(row.attempts, &next) {
            Ok(()) => true,
            Err(err) => {
                eprintln!(
                    "[checkpoint] could not record delivery to {} at size {}: {err}",
                    self.witness_id, row.checkpoint_size
                );
                false
            }
        }
    }

    /// A failed attempt: logged and recorded on the row, which stays due.
    fn fail(&self, row: &WitnessState, why: &str) {
        eprintln!(
            "[checkpoint] checkpoint registration with {} at size {} failed (staying \
             self-checkpointed, retrying later): {why}",
            self.witness_id, row.checkpoint_size
        );
        self.commit(row, None, false, Some(row_error(why)));
    }

    /// This witness's row at `size`, and the cut's COSE bytes from it or,
    /// when it has none, from any other witness's row at that size.
    fn cut_at(&self, size: u64) -> Result<(Option<WitnessState>, Option<Vec<u8>>), String> {
        let own = self
            .backend
            .get_witness(self.witness_id, size)
            .map_err(|e| e.to_string())?;
        if let Some(row) = &own {
            return Ok((own.clone(), Some(row.checkpoint.clone())));
        }
        for other in self.all_witness_ids {
            if let Some(row) = self
                .backend
                .get_witness(other, size)
                .map_err(|e| e.to_string())?
            {
                return Ok((None, Some(row.checkpoint)));
            }
        }
        Ok((None, None))
    }

    /// Whether `(size, root)` is one of this log's cuts: the latest
    /// checkpoint, or the one a witness row at `size` carries.
    fn holds(&self, size: u64, root: &str) -> bool {
        if self
            .latest
            .is_some_and(|cp| cp.mmr_size == size && cp.root == root)
        {
            return true;
        }
        matches!(
            self.cut_at(size),
            Ok((_, Some(cose))) if decoded_root(&cose).as_deref() == Some(root)
        )
    }

    /// Close every queued row up to `accepted` as [`WITNESS_AHEAD`].
    /// Stops at a row that holds the witness, as the pass does, so a reopen
    /// (which queues held rows) sees the same queue.
    fn close_ahead(&self, queue: &mut VecDeque<u64>, accepted: u64) -> bool {
        while let Some(&size) = queue.front().filter(|&&s| s <= accepted) {
            match self.backend.get_witness(self.witness_id, size) {
                Ok(Some(row))
                    if row.permanent && row.receipt.is_none() && !is_witness_ahead(&row) =>
                {
                    return true;
                }
                Ok(Some(row)) if row.receipt.is_none() && !row.permanent => {
                    let why = format!("{WITNESS_AHEAD}{accepted}");
                    if !self.commit(&row, None, true, Some(why)) {
                        return false;
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    eprintln!(
                        "[checkpoint] reading the witness row for {} at size {size}: {err}",
                        self.witness_id
                    );
                    return false;
                }
            }
            queue.pop_front();
        }
        true
    }

    /// Send the witness every cut after `(accepted, root)` and before `row`'s,
    /// in order, read from the witness rows; record each receipt on this
    /// witness's own row where that row is still open (a closed row keeps
    /// its state). Returns how many were sent.
    fn catch_up(&self, row: &WitnessState, accepted: u64, root: &str) -> Result<usize, String> {
        let not_held = || {
            format!(
                "the witness accepted a checkpoint at size {accepted} with root {root}, which \
                 this log does not hold (a fork, or a log restarted under a reused log id: a \
                 node that lost its local state must start a new log id)"
            )
        };
        let mut between = Vec::new();
        let mut size = row_checkpoint(row)
            .ok_or("the row holds no readable checkpoint")?
            .prev_size;
        loop {
            if size < accepted || size == 0 {
                return Err(not_held());
            }
            let (own, cose) = self.cut_at(size)?;
            let cose = cose.ok_or_else(not_held)?;
            let cp = cll::checkpoint::verify_checkpoint_cose_offline(&cose)
                .decoded
                .ok_or_else(not_held)?;
            if size == accepted {
                if cp.root != root {
                    return Err(not_held());
                }
                break;
            }
            between.push((size, cose, own));
            size = cp.prev_size;
        }
        let mut sent = 0;
        for (size, cose, own) in between.iter().rev() {
            let resp = self
                .client
                .submit(cose)
                .map_err(|e| format!("sending size {size}: {e}"))?;
            sent += 1;
            let Some(own) = own.as_ref().filter(|r| r.receipt.is_none() && !r.permanent) else {
                continue;
            };
            // A row that moved under this state stops the pass.
            if !self.commit(own, Some(receipt_for(own, &resp)), false, None) {
                return Err(format!("could not record the receipt for size {size}"));
            }
        }
        Ok(sent)
    }
}

/// The root a checkpoint's COSE bytes state.
fn decoded_root(cose: &[u8]) -> Option<String> {
    cll::checkpoint::verify_checkpoint_cose_offline(cose)
        .decoded
        .map(|cp| cp.root)
}

impl CheckpointState {
    /// One delivery pass over every configured witness's rows (store path),
    /// with the caller's `&mut self` held throughout; the split form is
    /// [`Self::take_witness_delivery`].
    fn deliver_witness_rows(&mut self) -> bool {
        let Some(mut delivery) = self.take_witness_delivery() else {
            // Nothing queued: still pick up receipts written to the rows by
            // anything else, as every pass did before. Not while a split pass
            // is out, whose finish refreshes.
            if matches!(self.source, Source::Log { .. })
                && !self.witness_delivery_out.load(Ordering::Acquire)
            {
                self.refresh_latest_witnesses();
            }
            return false;
        };
        delivery.run();
        self.finish_witness_delivery(delivery)
    }

    /// Rebuild the latest checkpoint's witnesses from its rows that hold a
    /// receipt, in `witness_urls` order (store path).
    fn refresh_latest_witnesses(&mut self) {
        let Source::Log { backend, .. } = &self.source else {
            return;
        };
        let Some(size) = self.substrate.last_checkpoint().map(|cp| cp.mmr_size) else {
            return;
        };
        let mut witnesses = Vec::new();
        for url in &self.cfg.witness_urls {
            match backend.get_witness(url, size) {
                Ok(row) => witnesses.extend(row.as_ref().and_then(witness_from_row)),
                Err(err) => eprintln!(
                    "[checkpoint] reading the witness row for {url} at size {size}: {err}"
                ),
            }
        }
        if let Some(current) = self.substrate.last_checkpoint_witnesses_mut() {
            *current = witnesses;
        }
    }
}

/// The witness-list prefix that names a SCRAPI Transparency Service rather
/// than a `/checkpoints` witness: `scrapi+https://ts.example` registers
/// checkpoints through SCRAPI `POST /entries` at `https://ts.example`.
const SCRAPI_PREFIX: &str = "scrapi+";

/// [`SCRAPI_PREFIX`] as a CLL witness row key: `+` is not a CLL identifier
/// character, so the store path files a `scrapi+` entry's rows under this form.
const SCRAPI_ROW_PREFIX: &str = "scrapi:";

/// The base URL of the SCRAPI service `ts_url` names, or `None` for a
/// `/checkpoints` witness. Only `scrapi+http://` and `scrapi+https://` select
/// SCRAPI; any other entry, including one with a different `scrapi+` scheme,
/// stays a `/checkpoints` witness and fails there as it always did.
fn scrapi_base(ts_url: &str) -> Option<&str> {
    let rest = ts_url
        .strip_prefix(SCRAPI_PREFIX)
        .or_else(|| ts_url.strip_prefix(SCRAPI_ROW_PREFIX))?;
    (rest.starts_with("http://") || rest.starts_with("https://")).then_some(rest)
}

/// The client registering with the witness at `ts_url`: that URL, verbatim
/// (no alias, no rewriting). A `scrapi+http(s)://` entry goes to the SCRAPI
/// client with the prefix removed; its rows, receipts and backfills are still
/// keyed by the entry as configured.
fn client_for(ts_url: &str) -> Result<WitnessClient, String> {
    match scrapi_base(ts_url) {
        Some(base) => ScrapiClient::new(base)
            .map(WitnessClient::Scrapi)
            .map_err(|e| e.to_string()),
        None => HttpWitnessClient::new(ts_url)
            .map(WitnessClient::Http)
            .map_err(|e| e.to_string()),
    }
}

/// The client for one witness-list entry: a `/checkpoints` witness or a
/// SCRAPI Transparency Service. Both are [`Submitter`]s.
enum WitnessClient {
    Http(HttpWitnessClient),
    Scrapi(ScrapiClient),
}

impl WitnessClient {
    /// The URL submissions are posted to.
    #[cfg(test)]
    fn endpoint(&self) -> &str {
        match self {
            Self::Http(c) => c.endpoint(),
            Self::Scrapi(c) => c.endpoint(),
        }
    }
}

impl Submitter for WitnessClient {
    fn submit(&self, checkpoint: &[u8]) -> Result<Receipt, SubmitError> {
        match self {
            Self::Http(c) => c.submit(checkpoint),
            Self::Scrapi(c) => c.submit(checkpoint),
        }
    }
}

/// Attempt registration with each of `ts_urls`, appending any success onto
/// `cp.witnesses` in place. Returns the subset still unregistered. Never
/// lets a network error propagate -- an unreachable witness leaves this
/// checkpoint self-checkpointed, retried later.
///
/// **Catch-up on a continuity refusal.** A witness refuses (409) a
/// checkpoint whose `prev_size`/`prev_root` is not the checkpoint IT last
/// accepted for this log, naming that one in the body. That happens
/// whenever the witness missed a checkpoint in this log's chain: push-time
/// cuts are never offered on their own, and a registration that failed
/// during an outage is superseded by the next checkpoint. When the named
/// checkpoint is in `checkpoints_path`, every later one is sent in order
/// (each chains from the one before, with its own consistency proof), then
/// `cp` again -- so the witness's view catches up to this log without
/// re-signing anything. A witness already at or past `cp` can never
/// register it and is dropped from pending; a witness holding a checkpoint
/// this log does not have stays pending, and the message says a log that
/// lost its local state must start a new log id.
fn register_with(
    cp: &mut CheckpointRecord,
    checkpoint_cose: Option<&[u8]>,
    ts_urls: &[String],
    checkpoints_path: &Path,
) -> Vec<String> {
    let mut still_pending = Vec::new();
    for ts_url in ts_urls {
        let Some(cose) = checkpoint_cose else {
            eprintln!("[checkpoint] skipping witness registration with {ts_url}: no COSE-wire checkpoint to send");
            still_pending.push(ts_url.clone());
            continue;
        };
        // Each witness is reached through its own client, at exactly the
        // URL the operator configured: a request for one witness never goes
        // to another, and none goes to a witness that is not configured.
        let client = match client_for(ts_url) {
            Ok(client) => client,
            Err(why) => {
                eprintln!(
                    "[checkpoint] cannot register with {ts_url} (staying self-checkpointed): {why}"
                );
                still_pending.push(ts_url.clone());
                continue;
            }
        };
        let client_ref = &client;
        let mut result = client_ref.submit(cose);
        if let Err(err) = &result {
            if let Some((accepted_size, accepted_root)) = continuity_refusal(err) {
                if accepted_size >= cp.mmr_size {
                    // Only drop it when the witness's checkpoint is one of
                    // this log's own: then the witness is simply ahead on
                    // this chain. A size this log never checkpointed at (or
                    // a different root) is a different history.
                    let holds = (accepted_size == cp.mmr_size && accepted_root == cp.root)
                        || log_holds_checkpoint(checkpoints_path, accepted_size, &accepted_root);
                    if holds {
                        eprintln!(
                            "[checkpoint] {ts_url} already accepted this log's checkpoint at size \
                             {accepted_size}, at or past this one ({}); it cannot register this \
                             one, dropping it from pending",
                            cp.mmr_size
                        );
                        continue;
                    }
                    eprintln!(
                        "[checkpoint] {ts_url} holds a checkpoint at size {accepted_size} with root \
                         {accepted_root}, which this log does not hold (a fork, or a log restarted \
                         under a reused log id: a node that lost its local state must start a new \
                         log id); keeping it pending"
                    );
                } else {
                    match catch_up_witness(
                    client_ref,
                    ts_url,
                    checkpoints_path,
                    cp.mmr_size,
                    accepted_size,
                    &accepted_root,
                ) {
                    Ok(sent) => {
                        eprintln!(
                            "[checkpoint] caught {ts_url} up from size {accepted_size} with \
                             {sent} earlier checkpoint(s); resending size {}",
                            cp.mmr_size
                        );
                        result = client_ref.submit(cose);
                    }
                    Err(reason) => eprintln!(
                        "[checkpoint] could not catch {ts_url} up from size {accepted_size}: {reason}"
                    ),
                }
                }
            }
        }
        match result {
            Ok(resp) => cp.witnesses.push(witness_from_receipt(ts_url, &resp)),
            Err(err) => {
                eprintln!(
                    "[checkpoint] checkpoint registration with {ts_url} failed (staying \
                     self-checkpointed, retrying later): {err}"
                );
                still_pending.push(ts_url.clone());
            }
        }
    }
    still_pending
}

/// The witness's own last-accepted `(mmr_size, root)` from a 409
/// continuity refusal (`{"detail": {"last_accepted_mmr_size",
/// "last_accepted_root", ...}}`), or `None` for any other error.
fn continuity_refusal(err: &SubmitError) -> Option<(u64, String)> {
    let SubmitError::Http { status: 409, body } = err else {
        return None;
    };
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let detail = value.get("detail")?;
    let size = detail.get("last_accepted_mmr_size")?.as_u64()?;
    let root = detail.get("last_accepted_root")?.as_str()?.to_string();
    Some((size, root))
}

/// Whether `checkpoints_path` holds a checkpoint at `size` with `root`.
fn log_holds_checkpoint(checkpoints_path: &Path, size: u64, root: &str) -> bool {
    cll::store::read_checkpoints(checkpoints_path).is_ok_and(|lines| {
        lines
            .iter()
            .any(|l| l.record.mmr_size == size && l.record.root == root)
    })
}

/// Send the witness every checkpoint in `checkpoints_path` after the one at
/// `(accepted_size, accepted_root)` and before `up_to_size`, in order,
/// stopping at the first failure. Returns how many were sent.
fn catch_up_witness(
    client: &dyn Submitter,
    ts_url: &str,
    checkpoints_path: &Path,
    up_to_size: u64,
    accepted_size: u64,
    accepted_root: &str,
) -> Result<usize, String> {
    let lines = cll::store::read_checkpoints(checkpoints_path).map_err(|e| e.to_string())?;
    let start = lines
        .iter()
        .position(|l| l.record.mmr_size == accepted_size && l.record.root == accepted_root)
        .ok_or_else(|| {
            format!(
                "the witness accepted a checkpoint at size {accepted_size} with root \
                 {accepted_root}, which this log does not hold (a fork, or a log restarted \
                 under a reused log id: a node that lost its local state must start a new \
                 log id)"
            )
        })?;
    let mut sent = 0;
    for line in lines[start + 1..]
        .iter()
        .filter(|l| l.record.mmr_size < up_to_size)
    {
        let cose_hex = line.checkpoint_cose_hex.as_deref().ok_or_else(|| {
            format!(
                "the checkpoint at size {} has no COSE-wire form to send",
                line.record.mmr_size
            )
        })?;
        let cose = hex::decode(cose_hex).map_err(|e| e.to_string())?;
        let resp = client
            .submit(&cose)
            .map_err(|e| format!("sending size {}: {e}", line.record.mmr_size))?;
        sent += 1;
        // The witness now holds this earlier checkpoint too: keep its
        // receipt beside it, as for any receipt that arrives after the cut.
        let backfill = WitnessBackfill {
            mmr_size: line.record.mmr_size,
            root: line.record.root.clone(),
            witness: witness_from_receipt(ts_url, &resp),
        };
        if let Err(err) = append_witness_backfill(checkpoints_path, &backfill) {
            eprintln!(
                "[checkpoint] could not record the receipt from {ts_url} for checkpoint {}: {err}",
                line.record.mmr_size
            );
        }
    }
    Ok(sent)
}

/// One newline-terminated `capsules.jsonl` line: its byte span and id.
struct LedgerLine {
    start: u64,
    end: u64,
    capsule_id: String,
}

/// Every complete (newline-terminated) line of `path` from byte `from` on.
/// See [`read_complete_lines_limit`].
fn read_complete_lines(
    path: &Path,
    from: u64,
    lines_before: usize,
) -> Result<Vec<LedgerLine>, CheckpointStateError> {
    read_complete_lines_limit(path, from, lines_before, usize::MAX)
}

/// Up to `limit` complete lines of `path` from byte `from` on, with their
/// byte spans. A trailing line with no newline yet is an append still in
/// flight: not returned, not an error. Blank lines are skipped. A complete
/// line that is not a JSON object with a hex `capsule_id` is a hard error
/// (`lines_before` only numbers the error message).
fn read_complete_lines_limit(
    path: &Path,
    from: u64,
    lines_before: usize,
    limit: usize,
) -> Result<Vec<LedgerLine>, CheckpointStateError> {
    let mut out = Vec::new();
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(err) => return Err(err.into()),
    };
    file.seek(SeekFrom::Start(from))?;
    let mut reader = BufReader::new(file);
    let mut offset = from;
    let mut buf = Vec::new();
    let mut line_no = lines_before;
    while out.len() < limit {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 || buf.last() != Some(&b'\n') {
            break;
        }
        let start = offset;
        offset += n as u64;
        line_no += 1;
        let text = &buf[..n - 1];
        if text.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let value = crate::jcs::decode_record(text).map_err(|source| {
            CheckpointStateError::MalformedLine {
                line: line_no,
                source,
            }
        })?;
        let capsule_id = value
            .get("capsule_id")
            .and_then(serde_json::Value::as_str)
            .ok_or(CheckpointStateError::MissingCapsuleId { line: line_no })?
            .to_string();
        if record_id_from_hex(&capsule_id).is_none() {
            return Err(CheckpointStateError::BadCapsuleId {
                line: line_no,
                capsule_id,
            });
        }
        out.push(LedgerLine {
            start,
            end: offset,
            capsule_id,
        });
    }
    Ok(out)
}

/// Read every `capsule_id` in `path`, in file order. Tolerates a torn
/// trailing line (`Ledger::append` writes+fsyncs a
/// whole line before returning, but a reader racing a still-in-progress
/// write could still observe a partial final line): only the LAST line gets
/// this tolerance -- real corruption anywhere else in the file is NOT this
/// case and is still a hard error, never silently dropped.
/// Test-only since the incremental sync: the whole-file reader the tests use
/// to inspect a ledger.
#[cfg(test)]
fn read_capsule_ids(path: &Path) -> Result<Vec<String>, CheckpointStateError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let lines: Vec<String> = reader.lines().collect::<Result<_, _>>()?;
    let mut ids = Vec::with_capacity(lines.len());
    let last_index = lines.len().saturating_sub(1);
    for (i, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = crate::jcs::decode_record(line.as_bytes());
        let value = match parsed {
            Ok(v) => v,
            Err(_) if i == last_index => break,
            Err(source) => {
                return Err(CheckpointStateError::MalformedLine {
                    line: i + 1,
                    source,
                })
            }
        };
        let capsule_id = value
            .get("capsule_id")
            .and_then(serde_json::Value::as_str)
            .ok_or(CheckpointStateError::MissingCapsuleId { line: i + 1 })?
            .to_string();
        if record_id_from_hex(&capsule_id).is_none() {
            return Err(CheckpointStateError::BadCapsuleId {
                line: i + 1,
                capsule_id,
            });
        }
        ids.push(capsule_id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cll::checkpoint::verify_checkpoint_cose_offline;
    use cll::mmr::{
        add_leaf, consistency_proof, leaf_count as mmr_leaf_count, leaf_hash, peaks,
        root_from_peaks, Hash, NodeReader,
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn hex_to_digest(s: &str) -> Option<Hash> {
        record_id_from_hex(s)
    }

    fn leaf_positions_and_hashes(
        reader: &impl NodeReader,
        size: u64,
    ) -> Result<Vec<Hash>, cll::mmr::MmrError> {
        Ok(peaks(size)?.iter().map(|&p| reader.node(p)).collect())
    }

    /// The MMR over `capsules.jsonl`, rebuilt in memory independently of the
    /// substrate under test.
    fn independent_mmr(dir: &Path) -> cll::mmr::MemoryNodeStore {
        let mut mem = cll::mmr::MemoryNodeStore::new();
        for id in read_capsule_ids(&dir.join("capsules.jsonl")).unwrap() {
            add_leaf(&mut mem, leaf_hash(&hex_to_digest(&id).unwrap())).unwrap();
        }
        mem
    }

    fn write_capsule(dir: &Path, seed: &str) -> String {
        use sha2::{Digest, Sha256};
        let capsule_id = hex::encode(Sha256::digest(seed.as_bytes()));
        let line = json!({"capsule_id": capsule_id, "seed": seed});
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("capsules.jsonl"))
            .unwrap();
        writeln!(f, "{}", serde_json::to_string(&line).unwrap()).unwrap();
        capsule_id
    }

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn empty_ledger_loads_with_no_pending_backlog() {
        let dir = tempfile::tempdir().unwrap();
        let (state, report) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        assert_eq!(state.leaf_count(), 0);
        assert!(state.last_checkpoint().is_none());
        assert_eq!(report.leaves_indexed_this_load, 0);
    }

    #[test]
    fn tick_below_cadence_does_not_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: Vec::new(),
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let cp = state.tick(&signer(), &anchor).unwrap();
        assert!(
            cp.is_none(),
            "below both cadence legs -- must not checkpoint"
        );
    }

    #[test]
    fn reconnect_commits_backlog_immediately_ignoring_cadence() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        write_capsule(dir.path(), "two");
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: Vec::new(),
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let cp = state
            .reconnect(&signer(), &anchor)
            .unwrap()
            .expect("reconnect must commit the backlog");
        assert_eq!(cp.log_id, "test-log");
        assert!(cp.mmr_size > 0);
        assert!(
            cp.verify_signature_offline(),
            "self-signed checkpoint must verify offline"
        );
        assert_eq!(state.entries_since_checkpoint, 0);
    }

    #[test]
    fn only_if_new_activity_an_idle_reconnect_is_a_noop() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        let cfg = CheckpointCadenceConfig::default();
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg.clone()).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        state.reconnect(&signer(), &anchor).unwrap();

        // A second reconnect with nothing new must be a no-op -- no second
        // checkpoint for a caught-up log.
        let second = state.reconnect(&signer(), &anchor).unwrap();
        assert!(second.is_none());
    }

    #[test]
    fn restart_reuses_durable_node_store_without_rehashing_old_leaves() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        write_capsule(dir.path(), "two");
        {
            let (mut state, report) =
                CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                    .unwrap();
            assert_eq!(report.leaves_indexed_this_load, 2);
            let anchor = AnchorClient::new("http://127.0.0.1:1");
            state.reconnect(&signer(), &anchor).unwrap();
        }
        write_capsule(dir.path(), "three");
        // Second load: only the ONE new leaf should be (re)hashed, not the
        // two already durable in mmr_nodes.dat.
        let (state2, report2) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        assert_eq!(report2.leaves_indexed_this_load, 1);
        assert_eq!(state2.leaf_count(), 3);
    }

    #[test]
    fn checkpoint_root_matches_independent_mmr_computation() {
        let dir = tempfile::tempdir().unwrap();
        let ids = vec![
            write_capsule(dir.path(), "a"),
            write_capsule(dir.path(), "b"),
            write_capsule(dir.path(), "c"),
        ];
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let cp = state.reconnect(&signer(), &anchor).unwrap().unwrap();

        // Independently rebuild the MMR in memory from the same capsule_ids
        // and confirm the root matches -- the checkpoint's root is not just
        // "whatever the durable store produced", it is the actual MMRIVER
        // root over these exact leaves in this exact order.
        let mut mem = cll::mmr::MemoryNodeStore::new();
        for id in &ids {
            let digest = hex_to_digest(id).unwrap();
            add_leaf(&mut mem, leaf_hash(&digest)).unwrap();
        }
        let expected_root = hex::encode(root_from_peaks(
            &leaf_positions_and_hashes(&mem, mem.size()).unwrap(),
        ));
        assert_eq!(cp.root, expected_root);
    }

    #[test]
    fn cose_wire_checkpoint_verifies_offline_and_covers_consistency() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "a");
        write_capsule(dir.path(), "b");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        state.reconnect(&signer(), &anchor).unwrap();
        write_capsule(dir.path(), "c");
        let cp2 = state.reconnect(&signer(), &anchor).unwrap().unwrap();
        assert!(
            cp2.prev_size > 0,
            "second checkpoint must chain from the first"
        );

        let cose = state
            .substrate
            .last_checkpoint_cose()
            .expect("COSE bytes must have been built");
        let verified = verify_checkpoint_cose_offline(cose);
        assert!(
            verified.ok,
            "COSE checkpoint must verify offline: {:?}",
            verified.errors
        );
        let decoded = verified.decoded.unwrap();
        assert!(
            decoded.consistency_proof.is_some(),
            "chained checkpoint must carry a consistency proof"
        );
        assert_eq!(decoded.mmr_size, cp2.mmr_size);
        assert_eq!(decoded.root, cp2.root);
    }

    #[test]
    fn rollback_is_detected_not_silently_re_checkpointed() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "a");
        write_capsule(dir.path(), "b");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        state.reconnect(&signer(), &anchor).unwrap();

        // Simulate a mutated ledger: rewrite the persisted checkpoint so it
        // claims a root the current MMR does not actually have at that size
        // (the replace also rewrites that root inside the COSE wire form; only
        // the JSON record's root matters to the rollback check).
        let path = dir.path().join("checkpoints.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let recorded = state.last_checkpoint().unwrap().root.clone();
        std::fs::write(&path, text.replace(&recorded, &"f".repeat(64))).unwrap();
        drop(state);
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        assert_eq!(state.last_checkpoint().unwrap().root, "f".repeat(64));
        write_capsule(dir.path(), "c");
        state.sync().unwrap();
        let err = state.checkpoint_now(&signer(), &anchor, true).unwrap_err();
        assert!(matches!(err, CheckpointStateError::RollbackRoot { .. }));
    }

    #[test]
    fn empty_mmr_refuses_to_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let err = state.checkpoint_now(&signer(), &anchor, true).unwrap_err();
        assert!(matches!(err, CheckpointStateError::EmptyMmr));
    }

    #[test]
    fn node_store_ahead_of_ledger_is_a_hard_error() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "a");
        write_capsule(dir.path(), "b");
        {
            let (_state, _) =
                CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                    .unwrap();
        }
        // Truncate capsules.jsonl back to one entry -- the durable node
        // store now claims more leaves than the ledger actually has.
        let ids = read_capsule_ids(&dir.path().join("capsules.jsonl")).unwrap();
        assert_eq!(ids.len(), 2);
        let single = json!({"capsule_id": ids[0], "seed": "a"});
        std::fs::write(
            dir.path().join("capsules.jsonl"),
            format!("{}\n", serde_json::to_string(&single).unwrap()),
        )
        .unwrap();

        let err =
            match CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
            {
                Err(e) => e,
                Ok(_) => panic!("expected NodeStoreAheadOfLedger, load succeeded"),
            };
        assert!(matches!(
            err,
            CheckpointStateError::NodeStoreAheadOfLedger { .. }
        ));
    }

    /// The backfill-incident shape,
    /// live-state leg: a chain REWRITTEN in place (same leaf count,
    /// different tail capsule_id) under an already-synced state must make
    /// `tick` error -- never emit a checkpoint whose root commits to the
    /// superseded leaves.
    #[test]
    fn rewritten_chain_under_live_state_errors_on_sync_instead_of_emitting() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        write_capsule(dir.path(), "two");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        assert_eq!(state.leaf_count(), 2);

        // Rewrite the chain: keep entry one, replace entry two with a
        // DIFFERENT capsule -- same count, different leaf set (exactly what
        // the received-half backfill did to the run-5 ledger).
        let ids = read_capsule_ids(&dir.path().join("capsules.jsonl")).unwrap();
        let keep = json!({"capsule_id": ids[0], "seed": "one"});
        std::fs::write(
            dir.path().join("capsules.jsonl"),
            format!("{}\n", serde_json::to_string(&keep).unwrap()),
        )
        .unwrap();
        write_capsule(dir.path(), "two-rewritten");

        // `reconnect` (not `tick`): it checkpoints unconditionally on a
        // backlog, so WITHOUT the guard this call would emit a checkpoint
        // whose root commits to the pre-rewrite leaves -- the exact silent
        // wrong commitment the incident produced.
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let err = state.reconnect(&signer(), &anchor).unwrap_err();
        assert!(
            matches!(
                err,
                CheckpointStateError::NodeStoreDivergedFromLedger { leaf_index: 1, .. }
            ),
            "expected NodeStoreDivergedFromLedger, got: {err}"
        );
        assert!(
            !dir.path().join("checkpoints.jsonl").exists(),
            "a diverged store must never have emitted a checkpoint"
        );
    }

    /// Restart leg: the same rewrite
    /// discovered at `load` time -- including a MID-chain rewrite that
    /// preserves the tail, which only the full prefix check can see.
    #[test]
    fn rewritten_chain_under_existing_node_store_errors_on_load() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        write_capsule(dir.path(), "two");
        write_capsule(dir.path(), "three");
        {
            let (_state, _) =
                CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                    .unwrap();
        }
        // Rewrite the MIDDLE entry only -- first and last leaves unchanged,
        // so a last-leaf-only check would miss it.
        let ids = read_capsule_ids(&dir.path().join("capsules.jsonl")).unwrap();
        std::fs::write(dir.path().join("capsules.jsonl"), "").unwrap();
        let first = json!({"capsule_id": ids[0], "seed": "one"});
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("capsules.jsonl"))
            .unwrap();
        writeln!(f, "{}", serde_json::to_string(&first).unwrap()).unwrap();
        drop(f);
        write_capsule(dir.path(), "two-rewritten");
        let last = json!({"capsule_id": ids[2], "seed": "three"});
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("capsules.jsonl"))
            .unwrap();
        writeln!(f, "{}", serde_json::to_string(&last).unwrap()).unwrap();
        drop(f);

        let err =
            match CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
            {
                Err(e) => e,
                Ok(_) => panic!("expected NodeStoreDivergedFromLedger, load succeeded"),
            };
        assert!(
            matches!(
                err,
                CheckpointStateError::NodeStoreDivergedFromLedger { leaf_index: 1, .. }
            ),
            "expected NodeStoreDivergedFromLedger at leaf 1, got: {err}"
        );
    }

    /// The tick leg's torn-tail tolerance: a transiently-short chain read
    /// (the cadence racing `Ledger::append` with no shared lock) makes
    /// `tick` return `Ok(None)` -- a soft skip, never a wedge -- and the
    /// very next tick over the settled file recovers and checkpoints. The
    /// SAME state at `load` stays hard
    /// (`node_store_ahead_of_ledger_is_a_hard_error` above), and a rewritten
    /// chain stays hard on tick
    /// (`rewritten_chain_under_live_state_errors_on_sync_instead_of_emitting`).
    #[test]
    fn transiently_short_chain_read_is_soft_on_tick_and_recovers_next_tick() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        write_capsule(dir.path(), "two");
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 1, // due immediately once sync succeeds
            cadence_seconds: 300,
            witness_urls: Vec::new(),
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        assert_eq!(state.leaf_count(), 2);

        // Simulate the torn-tail read: the reader observes only the first
        // line while the second append is in flight.
        let capsules_path = dir.path().join("capsules.jsonl");
        let settled = std::fs::read_to_string(&capsules_path).unwrap();
        let first_line = settled.lines().next().unwrap();
        std::fs::write(&capsules_path, format!("{first_line}\n")).unwrap();

        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let soft = state.tick(&signer(), &anchor).unwrap();
        assert!(
            soft.is_none(),
            "a transiently-short read must soft-skip the tick"
        );
        assert!(
            !dir.path().join("checkpoints.jsonl").exists(),
            "the soft-skipped tick must not have emitted a checkpoint"
        );

        // The write settles; the next tick recovers and checkpoints.
        std::fs::write(&capsules_path, settled).unwrap();
        let cp = state
            .tick(&signer(), &anchor)
            .unwrap()
            .expect("the next tick over the settled chain must checkpoint");
        assert_eq!(mmr_leaf_count(cp.mmr_size).unwrap(), 2);
    }

    #[test]
    fn torn_trailing_capsule_line_is_tolerated_not_a_hard_error() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "a");
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("capsules.jsonl"))
            .unwrap();
        write!(f, "{{\"capsule_id\":\"dead").unwrap(); // no trailing newline: a torn write
        drop(f);

        let ids = read_capsule_ids(&dir.path().join("capsules.jsonl")).unwrap();
        assert_eq!(
            ids.len(),
            1,
            "the torn trailing line must be skipped, not raise"
        );
    }

    #[test]
    fn witness_registration_failure_leaves_checkpoint_self_checkpointed_and_pending() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "a");
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            // Port 1 refuses connections deterministically -- a stand-in
            // for an unreachable witness without a live network dependency.
            witness_urls: vec!["http://127.0.0.1:1/".to_string()],
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let cp = state
            .reconnect(&signer(), &anchor)
            .unwrap()
            .expect("checkpoint must still be produced");
        assert!(
            cp.witnesses.is_empty(),
            "an unreachable witness must not be recorded as succeeded"
        );
        assert_eq!(
            state.pending_witness_urls.len(),
            1,
            "the failed URL must be queued for retry"
        );
    }

    fn checkpoint_lines(dir: &Path) -> usize {
        cll::store::read_checkpoints(dir.join("checkpoints.jsonl"))
            .unwrap()
            .len()
    }

    fn assert_covers(coverage: &Coverage, capsule_id: &str) {
        let root: Hash = hex_to_digest(&coverage.checkpoint.root).unwrap();
        let body = hex_to_digest(capsule_id).unwrap();
        assert!(
            verify_inclusion(
                &root,
                coverage.checkpoint.mmr_size,
                coverage.leaf_index,
                &body,
                &coverage.proof,
            ),
            "the inclusion proof must reconstruct the covering checkpoint's root"
        );
        assert!(coverage.checkpoint.verify_signature_offline());
    }

    #[test]
    fn checkpoint_covering_cuts_a_checkpoint_whose_proof_verifies() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        let two = write_capsule(dir.path(), "two");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");

        let coverage = state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
        assert!(coverage.cut_new);
        assert_eq!(coverage.leaf_index, 1);
        assert_covers(&coverage, &two);
        assert_eq!(
            checkpoint_lines(dir.path()),
            1,
            "a push cut is persisted like any checkpoint"
        );
        assert_eq!(state.entries_since_checkpoint, 0);
    }

    #[test]
    fn checkpoint_covering_reuses_a_checkpoint_that_already_covers_the_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let one = write_capsule(dir.path(), "one");
        let two = write_capsule(dir.path(), "two");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");

        let first = state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
        // A burst: the earlier leaf is already under the checkpoint just cut.
        let second = state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        assert!(
            !second.cut_new,
            "a covered leaf must not cut a second checkpoint"
        );
        assert_eq!(second.checkpoint, first.checkpoint);
        assert_covers(&second, &one);
        assert_eq!(checkpoint_lines(dir.path()), 1);
    }

    #[test]
    fn checkpoint_covering_a_capsule_not_in_the_ledger_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let err = state
            .checkpoint_covering(&"f".repeat(64), &signer(), &anchor)
            .unwrap_err();
        assert!(matches!(
            err,
            CheckpointStateError::CapsuleNotInLedger { .. }
        ));
        assert_eq!(checkpoint_lines(dir.path()), 0);
    }

    #[test]
    fn successive_push_cuts_chain_and_stay_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let one = write_capsule(dir.path(), "one");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let first = state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        let two = write_capsule(dir.path(), "two");
        let three = write_capsule(dir.path(), "three");
        let second = state
            .checkpoint_covering(&three, &signer(), &anchor)
            .unwrap();
        assert!(second.cut_new);
        assert_eq!(second.checkpoint.prev_size, first.checkpoint.mmr_size);
        assert_eq!(second.checkpoint.prev_root, first.checkpoint.root);
        assert_covers(&second, &three);

        // The earlier checkpoint is a prefix of the later one.
        let proof = consistency_proof(
            &independent_mmr(dir.path()),
            first.checkpoint.mmr_size,
            second.checkpoint.mmr_size,
        )
        .unwrap();
        assert!(cll::mmr::verify_consistency(
            &hex_to_digest(&first.checkpoint.root).unwrap(),
            first.checkpoint.mmr_size,
            &hex_to_digest(&second.checkpoint.root).unwrap(),
            second.checkpoint.mmr_size,
            &proof,
        ));

        // A leaf cut under the first checkpoint still proves under the second.
        let reused = state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
        assert!(!reused.cut_new);
        assert_covers(&reused, &two);
    }

    #[test]
    fn a_push_cut_is_not_witnessed_until_the_clock_offers_the_latest_one() {
        let dir = tempfile::tempdir().unwrap();
        let one = write_capsule(dir.path(), "one");
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            // Unreachable: any registration attempt fails and stays pending,
            // which is how this test observes whether one was made.
            witness_urls: vec!["http://127.0.0.1:1".to_string()],
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");

        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        assert!(
            state.pending_witness_urls.is_empty(),
            "a push cut must never register with a witness per turn"
        );
        assert!(state.witness_deferred);

        // The clock leg: nothing new to cut, but the deferred checkpoint is
        // offered once (it fails against the unreachable URL and stays queued).
        assert!(state.tick(&signer(), &anchor).unwrap().is_none());
        assert!(!state.witness_deferred);
        assert_eq!(
            state.pending_witness_urls,
            vec!["http://127.0.0.1:1".to_string()]
        );
        assert_eq!(
            checkpoint_lines(dir.path()),
            1,
            "the tick must not cut a second checkpoint"
        );
    }

    #[test]
    fn after_a_restart_a_covered_leaf_reuses_the_persisted_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let one = write_capsule(dir.path(), "one");
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        {
            let (mut state, _) =
                CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                    .unwrap();
            state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        }
        let (mut reopened, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let coverage = reopened
            .checkpoint_covering(&one, &signer(), &anchor)
            .unwrap();
        assert!(!coverage.cut_new);
        assert_covers(&coverage, &one);
        assert_eq!(checkpoint_lines(dir.path()), 1);
    }

    /// S4: a push must not re-parse the whole ledger. Proof by
    /// behavior: after the first sync, the already-folded prefix is never
    /// read again -- so an in-place change to an early line (which a full
    /// re-parse would trip over) does not stop covering a NEW leaf.
    #[test]
    fn s4_covering_a_new_leaf_reads_only_the_new_tail() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..50 {
            write_capsule(dir.path(), &format!("early-{i}"));
        }
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        // Garble the FIRST line's bytes in place (same length, no longer JSON).
        let path = dir.path().join("capsules.jsonl");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] = b'#';
        std::fs::write(&path, &bytes).unwrap();

        let fresh = write_capsule(dir.path(), "fresh");
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        let coverage = state
            .checkpoint_covering(&fresh, &signer(), &anchor)
            .unwrap();
        assert_eq!(coverage.leaf_index, 50);
        assert_covers(&coverage, &fresh);
    }

    #[test]
    fn s4_a_line_still_being_written_is_folded_once_its_newline_lands() {
        let dir = tempfile::tempdir().unwrap();
        write_capsule(dir.path(), "one");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        use sha2::{Digest, Sha256};
        use std::io::Write;
        let id = hex::encode(Sha256::digest(b"two"));
        let line = serde_json::to_string(&json!({"capsule_id": id})).unwrap();
        let path = dir.path().join("capsules.jsonl");
        let (head, tail) = line.split_at(10);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        write!(f, "{head}").unwrap();
        assert_eq!(state.sync().unwrap(), 0, "a torn tail is not folded");
        writeln!(f, "{tail}").unwrap();
        assert_eq!(state.sync().unwrap(), 1);
        assert_eq!(state.leaf_count(), 2);
        assert_eq!(state.leaf_index_by_id.get(&id), Some(&1));
    }

    /// A minimal witness with capsule-anchor's continuity rule: the first
    /// checkpoint for a log is accepted; a later one only if its
    /// `prev_size`/`prev_root` equal the last one accepted, else 409 naming
    /// that one. `tip` seeds the witness's state (a witness that already
    /// holds some checkpoint). Records the sizes it accepted.
    struct ContinuityWitness {
        url: String,
        accepted: std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
        /// Every request it was sent, accepted or not.
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        /// The witness's own key: every receipt it issues is a COSE_Sign1
        /// over the checkpoint's entry hash, signed with it.
        key: ed25519_dalek::VerifyingKey,
        /// While set, every request gets a 503 and changes nothing: the
        /// witness is down.
        down: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// While set, a checkpoint that chains is accepted but the reply is
        /// a 503: the response is lost on the way back.
        lose_response: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// While set, an accepted checkpoint's receipt comes back as text
        /// that is not base64.
        garble_receipt: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// The checkpoint it last accepted; a test may set it back (a witness
        /// restored from an older backup).
        tip: std::sync::Arc<std::sync::Mutex<Option<(u64, String)>>>,
        /// `(mmr_size, entry_hash, receipt_b64)` of every receipt it issued.
        issued: std::sync::Arc<std::sync::Mutex<Vec<(u64, String, String)>>>,
    }

    /// Whether a filed receipt was issued by the witness holding `key`: it
    /// verifies under that key, names the URL it is filed under, and is over
    /// that checkpoint's entry hash.
    fn issued_by(w: &CheckpointWitness, key: &ed25519_dalek::VerifyingKey) -> bool {
        use base64::Engine;
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&w.receipt_b64) else {
            return false;
        };
        match crate::cose::verify_signed_statement(&bytes, key) {
            Ok(v) => {
                v.payload == w.entry_hash.as_bytes()
                    && v.issuer.as_deref() == Some(w.ts_url.as_str())
            }
            Err(_) => false,
        }
    }

    fn continuity_witness(tip: Option<(u64, String)>) -> ContinuityWitness {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let accepted = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = accepted.clone();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = hits.clone();
        let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let key = signing.verifying_key();
        let issuer = url.clone();
        let down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_down = down.clone();
        let lose_response = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_lost = lose_response.clone();
        let issued = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let issuing = issued.clone();
        let garble_receipt = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_garbled = garble_receipt.clone();
        let tip = std::sync::Arc::new(std::sync::Mutex::new(tip));
        let shared_tip = tip.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let body = loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    if buf.len() >= end + 4 + len {
                        break Some(buf[end + 4..end + 4 + len].to_vec());
                    }
                };
                let Some(body) = body else { continue };
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if is_down.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    continue;
                }
                let decoded = verify_checkpoint_cose_offline(&body).decoded.unwrap();
                let mut tip = shared_tip.lock().unwrap();
                let chains = match &*tip {
                    None => true,
                    Some((size, root)) => decoded.prev_size == *size && decoded.prev_root == *root,
                };
                let (status, payload) = if chains {
                    *tip = Some((decoded.mmr_size, decoded.root.clone()));
                    seen.lock().unwrap().push(decoded.mmr_size);
                    // What a real witness returns: bound to this checkpoint.
                    let entry_hash = {
                        use sha2::{Digest, Sha256};
                        let digest = decoded.to_checkpoint_record().digest();
                        hex::encode(Sha256::digest(hex::decode(digest).unwrap()))
                    };
                    // Its receipt: signed with this witness's own key, over
                    // the entry hash, naming this witness.
                    let receipt = {
                        use base64::Engine;
                        let signed = crate::cose::build_signed_statement(
                            &crate::cose::SignedStatementInput {
                                payload: entry_hash.as_bytes(),
                                issuer: &issuer,
                                subject: &entry_hash,
                                content_type: "text/plain",
                            },
                            &signing,
                        );
                        base64::engine::general_purpose::STANDARD.encode(signed)
                    };
                    if is_lost.load(std::sync::atomic::Ordering::SeqCst) {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        continue;
                    }
                    let receipt = if is_garbled.load(std::sync::atomic::Ordering::SeqCst) {
                        "not base64!".to_string()
                    } else {
                        receipt
                    };
                    issuing.lock().unwrap().push((
                        decoded.mmr_size,
                        entry_hash.clone(),
                        receipt.clone(),
                    ));
                    (
                        "200 OK",
                        json!({"receipt_b64": receipt, "entry_hash": entry_hash,
                               "entry_hash_scheme": "legacy",
                               "leaf_index": 0, "tree_size": 1})
                        .to_string(),
                    )
                } else {
                    let (size, root) = tip.clone().unwrap();
                    (
                        "409 Conflict",
                        json!({"detail": {"error": "does not chain",
                               "last_accepted_mmr_size": size, "last_accepted_root": root}})
                        .to_string(),
                    )
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
            }
        });
        ContinuityWitness {
            url,
            accepted,
            hits,
            key,
            down,
            lose_response,
            garble_receipt,
            tip,
            issued,
        }
    }

    /// A URL nothing listens on: a witness that is down.
    fn down_witness_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        url
    }

    #[test]
    fn each_witness_gets_only_its_own_registration() {
        let a = continuity_witness(None);
        let b = continuity_witness(None);
        // The client a caller hands in, standing for a default witness that
        // is not configured: it must never be contacted.
        let unconfigured = continuity_witness(None);
        let dir = tempfile::tempdir().unwrap();
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: vec![a.url.clone(), b.url.clone()],
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        let anchor = AnchorClient::new(&unconfigured.url);
        write_capsule(dir.path(), "one");
        state.sync().unwrap();
        let cp = state.checkpoint_now(&signer(), &anchor, true).unwrap();

        assert_eq!(*a.accepted.lock().unwrap(), vec![cp.mmr_size]);
        assert_eq!(*b.accepted.lock().unwrap(), vec![cp.mmr_size]);
        assert_eq!(a.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(b.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            unconfigured.hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a witness that is not configured is never contacted"
        );
        // Each receipt is filed under the witness that issued it: it
        // verifies under that witness's own key, and not under the other's.
        assert_eq!(cp.witnesses.len(), 2);
        assert_ne!(cp.witnesses[0].ts_url, cp.witnesses[1].ts_url);
        for w in &cp.witnesses {
            let (own, other) = if w.ts_url == a.url {
                (&a.key, &b.key)
            } else {
                (&b.key, &a.key)
            };
            assert!(
                issued_by(w, own),
                "{} verifies under its own witness's key",
                w.ts_url
            );
            assert!(
                !issued_by(w, other),
                "{} does not verify under the other witness's key",
                w.ts_url
            );
        }
        assert!(state.pending_witness_urls.is_empty());
    }

    #[test]
    fn a_witness_that_is_down_stays_pending_and_no_one_else_is_asked() {
        let down = down_witness_url();
        let unconfigured = continuity_witness(None);
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&down)).unwrap();
        let anchor = AnchorClient::new(&unconfigured.url);
        write_capsule(dir.path(), "one");
        state.sync().unwrap();
        let cp = state.checkpoint_now(&signer(), &anchor, true).unwrap();

        assert!(cp.witnesses.is_empty(), "no receipt from anyone else");
        assert_eq!(state.pending_witness_urls, vec![down.clone()]);
        assert!(!state.retry_pending_witnesses(&anchor));
        assert_eq!(state.pending_witness_urls, vec![down]);
        assert_eq!(
            unconfigured.hits.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(read_witness_backfills(&dir.path().join("checkpoints.jsonl")).is_empty());
    }

    fn witnessed_cfg(url: &str) -> CheckpointCadenceConfig {
        CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: vec![url.to_string()],
            pad_bucket: 0,
        }
    }

    #[test]
    fn a_configured_witness_url_is_used_verbatim() {
        // The public witness's URL is not rewritten to another host.
        for url in [
            "https://witness.agentactioncapsule.org",
            "https://anchor.agentactioncapsule.org",
            "https://witness.example/base/",
        ] {
            assert_eq!(
                client_for(url).unwrap().endpoint(),
                format!("{}/checkpoints", url.trim_end_matches('/'))
            );
        }
        // A witness configured with a trailing slash is reached at its own
        // address, and its receipt is filed under the URL exactly as
        // configured.
        let witness = continuity_witness(None);
        let configured = format!("{}/", witness.url);
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&configured)).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1"); // not used to register
        let one = write_capsule(dir.path(), "one");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();
        assert_eq!(witness.accepted.lock().unwrap().len(), 1);
        let latest = state.last_checkpoint().unwrap();
        assert_eq!(latest.witnesses.len(), 1);
        assert_eq!(latest.witnesses[0].ts_url, configured);
    }

    #[test]
    fn a_receipt_the_client_refuses_leaves_the_witness_pending() {
        let witness = continuity_witness(None);
        set(&witness.garble_receipt, true);
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        let anchor = AnchorClient::new(&witness.url);
        let one = write_capsule(dir.path(), "one");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();
        assert!(state.last_checkpoint().unwrap().witnesses.is_empty());
        assert_eq!(state.pending_witness_urls, vec![witness.url.clone()]);
        // The witness did accept it, so once it answers well the next
        // attempt is refused as already held (409) and the witness is
        // dropped from pending with no receipt for that cut; the next cut
        // is delivered.
        set(&witness.garble_receipt, false);
        let two = write_capsule(dir.path(), "two");
        state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();
        assert!(state.pending_witness_urls.is_empty());
        assert_eq!(state.last_checkpoint().unwrap().witnesses.len(), 1);
    }

    #[test]
    fn a_witness_that_missed_push_cuts_is_caught_up_in_order() {
        let witness = continuity_witness(None);
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        let anchor = AnchorClient::new(&witness.url);

        // A: cut at push, offered on the next tick, accepted (first seen).
        let one = write_capsule(dir.path(), "one");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();
        let a = state.last_checkpoint().unwrap().mmr_size;
        assert_eq!(*witness.accepted.lock().unwrap(), vec![a]);

        // B and C: two push cuts; the tick offers only the latest, C, whose
        // prev is B -- a checkpoint the witness never saw.
        let two = write_capsule(dir.path(), "two");
        state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
        let b = state.last_checkpoint().unwrap().mmr_size;
        let three = write_capsule(dir.path(), "three");
        state
            .checkpoint_covering(&three, &signer(), &anchor)
            .unwrap();
        let c = state.last_checkpoint().unwrap().mmr_size;
        state.tick(&signer(), &anchor).unwrap();

        assert_eq!(*witness.accepted.lock().unwrap(), vec![a, b, c]);
        assert!(state.pending_witness_urls.is_empty());
        let latest = state.last_checkpoint().unwrap();
        assert_eq!(latest.witnesses.len(), 1);
        assert_eq!(latest.witnesses[0].ts_url, witness.url);

        // With record push on, every checkpoint here is a push-time cut, so
        // every receipt arrives after its line was written. Each one the
        // witness issued is kept, for B (sent while catching it up) as for
        // A and C, and is read back after a restart.
        let path = dir.path().join("checkpoints.jsonl");
        let backfills = read_witness_backfills(&path);
        let lines = cll::store::read_checkpoints(&path).unwrap();
        for size in [a, b, c] {
            let line = lines.iter().find(|l| l.record.mmr_size == size).unwrap();
            let record: CheckpointRecord =
                serde_json::from_value(serde_json::to_value(&line.record).unwrap()).unwrap();
            let witnesses = effective_witnesses(&record, &backfills);
            assert_eq!(witnesses.len(), 1, "checkpoint at size {size}");
            assert_eq!(witnesses[0].ts_url, witness.url);
            assert!(
                issued_by(&witnesses[0], &witness.key),
                "checkpoint at size {size}"
            );
        }
        drop(state);
        let (reloaded, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        assert_eq!(reloaded.last_checkpoint().unwrap().witnesses.len(), 1);
    }

    #[test]
    fn a_backlog_first_seen_by_a_tick_is_due_one_interval_later() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: Vec::new(),
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        write_capsule(dir.path(), "one");
        // This tick sees the new leaf and starts its age clock.
        assert!(state.tick(&signer(), &anchor).unwrap().is_none());
        assert!(state.pending_since.is_some());

        // Clearly younger than the cadence: not due.
        state.pending_since = Some(Instant::now() - std::time::Duration::from_secs(250));
        assert!(state.tick(&signer(), &anchor).unwrap().is_none());

        // The next tick fires one interval after the scheduled instant of the
        // one that started the clock, so the age it measures is a hair short.
        state.pending_since = Some(Instant::now() - std::time::Duration::from_millis(299_990));
        let cp = state.tick(&signer(), &anchor).unwrap();
        assert!(
            cp.is_some(),
            "a backlog one interval old must be cut, not left for the next tick"
        );
        assert!(state.pending_since.is_none());
    }

    #[test]
    fn a_push_cut_receipt_from_a_later_tick_is_kept_beside_the_checkpoint() {
        let witness = continuity_witness(None);
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        let anchor = AnchorClient::new(&witness.url);
        let one = write_capsule(dir.path(), "one");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();
        let cp = state.last_checkpoint().unwrap().clone();
        assert_eq!(
            cp.witnesses.len(),
            1,
            "in memory, the receipt is on the checkpoint"
        );

        // On disk, the checkpoint line predates the receipt...
        let checkpoints = dir.path().join("checkpoints.jsonl");
        let on_disk = cll::store::read_last_checkpoint(&checkpoints)
            .unwrap()
            .unwrap();
        assert!(on_disk.record.witnesses.is_empty());
        // ...and the receipt is recorded beside it, for that checkpoint.
        let backfills = read_witness_backfills(&checkpoints);
        assert_eq!(backfills.len(), 1);
        assert_eq!(
            (backfills[0].mmr_size, backfills[0].root.as_str()),
            (cp.mmr_size, cp.root.as_str())
        );
        assert_eq!(backfills[0].witness.ts_url, witness.url);

        // A restart sees it, and a later tick does not register again.
        drop(state);
        let (mut reloaded, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        assert_eq!(reloaded.last_checkpoint().unwrap().witnesses.len(), 1);
        reloaded.tick(&signer(), &anchor).unwrap();
        assert_eq!(*witness.accepted.lock().unwrap(), vec![cp.mmr_size]);
        assert_eq!(read_witness_backfills(&checkpoints).len(), 1);

        // A receipt in the file that is not bound to this checkpoint (here,
        // one whose entry_hash names another checkpoint) is not merged on load.
        let mut replayed = backfills[0].clone();
        replayed.witness.ts_url = "https://other.example".to_string();
        replayed.witness.entry_hash = "ab".repeat(32);
        append_witness_backfill(&checkpoints, &replayed).unwrap();
        drop(reloaded);
        let (again, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        let urls: Vec<&str> = again
            .last_checkpoint()
            .unwrap()
            .witnesses
            .iter()
            .map(|w| w.ts_url.as_str())
            .collect();
        assert_eq!(urls, [witness.url.as_str()]);
    }

    #[test]
    fn effective_witnesses_merges_only_receipts_bound_to_this_checkpoint() {
        let entry = |url: &str, receipt: &str, entry_hash: &str| CheckpointWitness {
            ts_url: url.to_string(),
            entry_hash: entry_hash.to_string(),
            receipt_b64: receipt.to_string(),
            leaf_index: 0,
            tree_size: 1,
            is_stub: false,
        };
        let dir = tempfile::tempdir().unwrap();
        let one = write_capsule(dir.path(), "one");
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", CheckpointCadenceConfig::default())
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        let mut cp = state.last_checkpoint().unwrap().clone();
        let bound = bound_entry_hash(&cp).unwrap();
        cp.witnesses = vec![entry("https://a.example", "old", &bound)];
        let at = |witness| WitnessBackfill {
            mmr_size: cp.mmr_size,
            root: cp.root.clone(),
            witness,
        };
        let backfills = vec![
            at(entry("https://a.example", "new", &bound)),
            at(entry("https://b.example", "b", &bound)),
            // A genuine-looking receipt for some other checkpoint: not bound.
            at(entry("https://e.example", "replayed", &"ab".repeat(32))),
            WitnessBackfill {
                mmr_size: cp.mmr_size + 1,
                ..at(entry("https://c.example", "other size", &bound))
            },
            WitnessBackfill {
                root: "00".repeat(32),
                ..at(entry("https://d.example", "other root", &bound))
            },
        ];
        let (merged, ignored) = effective_witnesses_noting(&cp, &backfills);
        assert_eq!(
            ignored,
            [format!(
                "ignoring the receipt from https://e.example recorded for checkpoint {}: its \
                 entry_hash is not bound to this checkpoint",
                cp.mmr_size
            )],
            "the replayed receipt is logged; other checkpoints' receipts are not this one's"
        );
        let got: Vec<(&str, &str)> = merged
            .iter()
            .map(|w| (w.ts_url.as_str(), w.receipt_b64.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![("https://a.example", "new"), ("https://b.example", "b")]
        );
    }

    fn backfill_line(n: u64) -> WitnessBackfill {
        WitnessBackfill {
            mmr_size: n,
            root: "11".repeat(32),
            witness: CheckpointWitness {
                ts_url: format!("https://w{n}.example"),
                entry_hash: "ab".repeat(32),
                receipt_b64: "c3R1Yg==".to_string(),
                leaf_index: 0,
                tree_size: 1,
                is_stub: false,
            },
        }
    }

    #[test]
    fn a_torn_final_line_is_ignored_and_the_next_record_is_not_glued_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let checkpoints = dir.path().join("checkpoints.jsonl");
        append_witness_backfill(&checkpoints, &backfill_line(1)).unwrap();
        // A write cut short before its newline: here the record itself is
        // complete and parses, so only the complete-lines rule keeps it out
        // (a write cut short can end on any byte, including a closing brace).
        let path = dir.path().join(WITNESS_BACKFILL_FILE);
        let tail = serde_json::to_string(&backfill_line(2)).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(tail.as_bytes());
        std::fs::write(&path, &bytes).unwrap();
        let (read, ignored) = read_witness_backfills_noting(&checkpoints);
        let read: Vec<u64> = read.iter().map(|b| b.mmr_size).collect();
        assert_eq!(read, [1], "a line without its newline is not a record yet");
        assert_eq!(
            ignored,
            [format!("ignoring the last line of {WITNESS_BACKFILL_FILE}: it has no newline (a write cut short)")]
        );

        append_witness_backfill(&checkpoints, &backfill_line(3)).unwrap();
        // The writer ended the torn line before writing its own.
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.split_terminator('\n').collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], tail, "the torn tail kept on its own line");
        assert_eq!(
            lines[2],
            serde_json::to_string(&backfill_line(3)).unwrap(),
            "the new record not glued onto it"
        );
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn each_bad_line_is_skipped_on_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let checkpoints = dir.path().join("checkpoints.jsonl");
        let mut bytes = Vec::new();
        for line in [
            serde_json::to_vec(&backfill_line(1)).unwrap(),
            b"not json".to_vec(),
            vec![0xff, 0xfe, b'{'],
            br#"{"mmr_size":"three"}"#.to_vec(),
            serde_json::to_vec(&backfill_line(5)).unwrap(),
        ] {
            bytes.extend(line);
            bytes.push(b'\n');
        }
        std::fs::write(dir.path().join(WITNESS_BACKFILL_FILE), bytes).unwrap();
        let read: Vec<u64> = read_witness_backfills(&checkpoints)
            .iter()
            .map(|b| b.mmr_size)
            .collect();
        assert_eq!(read, [1, 5]);
        let (_, ignored) = read_witness_backfills_noting(&checkpoints);
        let lines: Vec<&str> = ignored
            .iter()
            .map(|m| m.split(':').next().unwrap())
            .collect();
        assert_eq!(
            lines,
            [
                format!("ignoring line 2 of {WITNESS_BACKFILL_FILE}"),
                format!("ignoring line 3 of {WITNESS_BACKFILL_FILE}"),
                format!("ignoring line 4 of {WITNESS_BACKFILL_FILE}"),
            ],
            "one message per ignored line, naming it"
        );
    }

    #[test]
    fn a_witness_holding_a_checkpoint_this_log_lacks_stays_pending() {
        let witness = continuity_witness(Some((1, "cd".repeat(32))));
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        let anchor = AnchorClient::new(&witness.url);
        let one = write_capsule(dir.path(), "one");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        let two = write_capsule(dir.path(), "two");
        state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();

        assert!(witness.accepted.lock().unwrap().is_empty());
        assert_eq!(state.pending_witness_urls, vec![witness.url.clone()]);
    }

    #[test]
    fn a_witness_at_a_larger_size_this_log_never_held_stays_pending() {
        // A lost-state or forked node: the witness holds a later checkpoint
        // under this log id that is not one of this log's own. It must stay
        // pending (with the new-log-id message), never be silently dropped.
        let witness = continuity_witness(Some((1_000, "cd".repeat(32))));
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&witness.url)).unwrap();
        let anchor = AnchorClient::new(&witness.url);
        let one = write_capsule(dir.path(), "one");
        state.checkpoint_covering(&one, &signer(), &anchor).unwrap();
        state.tick(&signer(), &anchor).unwrap();

        assert!(witness.accepted.lock().unwrap().is_empty());
        assert_eq!(state.pending_witness_urls, vec![witness.url.clone()]);
    }

    /// Cut three checkpoints (no witness), return the dir and their lines.
    fn three_local_checkpoints() -> (tempfile::TempDir, Vec<cll::store::CheckpointLine>) {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg("http://127.0.0.1:1"))
                .unwrap();
        let anchor = AnchorClient::new("http://127.0.0.1:1");
        for seed in ["one", "two", "three"] {
            let id = write_capsule(dir.path(), seed);
            state.checkpoint_covering(&id, &signer(), &anchor).unwrap();
        }
        let lines = cll::store::read_checkpoints(dir.path().join("checkpoints.jsonl")).unwrap();
        assert_eq!(lines.len(), 3);
        (dir, lines)
    }

    fn register_line(
        witness: &ContinuityWitness,
        dir: &Path,
        line: &cll::store::CheckpointLine,
    ) -> Vec<String> {
        let mut cp: CheckpointRecord =
            serde_json::from_value(serde_json::to_value(&line.record).unwrap()).unwrap();
        let cose = hex::decode(line.checkpoint_cose_hex.as_ref().unwrap()).unwrap();
        register_with(
            &mut cp,
            Some(&cose),
            std::slice::from_ref(&witness.url),
            &dir.join("checkpoints.jsonl"),
        )
    }

    #[test]
    fn a_witness_ahead_on_this_logs_own_chain_is_dropped_from_pending() {
        let (dir, lines) = three_local_checkpoints();
        // The witness already holds this log's own later checkpoint (the
        // third); offering the second can never register there.
        let third = &lines[2].record;
        let witness = continuity_witness(Some((third.mmr_size, third.root.clone())));
        assert!(register_line(&witness, dir.path(), &lines[1]).is_empty());
        // The same when it holds exactly the checkpoint offered (its earlier
        // acceptance's response was lost).
        let witness = continuity_witness(Some((third.mmr_size, third.root.clone())));
        assert!(register_line(&witness, dir.path(), &lines[2]).is_empty());
        assert!(witness.accepted.lock().unwrap().is_empty());
    }

    #[test]
    fn continuity_refusal_reads_only_a_409_with_the_last_accepted_checkpoint() {
        let body = json!({"detail": {"error": "x", "last_accepted_mmr_size": 7,
                                     "last_accepted_root": "ef"}})
        .to_string();
        assert_eq!(
            continuity_refusal(&SubmitError::Http {
                status: 409,
                body: body.clone()
            }),
            Some((7, "ef".to_string()))
        );
        assert_eq!(
            continuity_refusal(&SubmitError::Http { status: 400, body }),
            None
        );
        assert_eq!(
            continuity_refusal(&SubmitError::Http {
                status: 409,
                body: "nope".into()
            }),
            None
        );
        assert_eq!(
            continuity_refusal(&SubmitError::Transport("down".into())),
            None
        );
    }

    // -- witnesses on a state kept in a CLL backend (`load_log`) --------------

    use cll::log::{CheckpointStateStore, EntryStore, WitnessStateStore};

    type MemoryLog = std::sync::Arc<cll::log::memory::MemoryStore>;

    fn memory_log() -> MemoryLog {
        std::sync::Arc::new(cll::log::memory::MemoryStore::new())
    }

    /// Append one entry to `log`, as a store-backed ledger does; returns its
    /// capsule_id.
    fn append_entry(log: &dyn EntryStore, seed: &str) -> String {
        use sha2::{Digest, Sha256};
        let value = Sha256::digest(seed.as_bytes()).to_vec();
        log.append(&cll::log::AppendInput {
            value: value.clone(),
            appended_at: Timestamp::now(),
        })
        .unwrap();
        hex::encode(value)
    }

    fn witnessed_by(urls: &[&str]) -> CheckpointCadenceConfig {
        CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: urls.iter().map(|u| u.to_string()).collect(),
            pad_bucket: 0,
        }
    }

    fn load_store(log: std::sync::Arc<dyn CheckpointLog>, urls: &[&str]) -> CheckpointState {
        CheckpointState::load_log(log, "test-log", witnessed_by(urls), &[&signer()])
            .unwrap()
            .0
    }

    fn row(log: &dyn WitnessStateStore, url: &str, size: u64) -> WitnessState {
        log.get_witness(url, size).unwrap().expect("a witness row")
    }

    /// The `CheckpointWitness` the flat path records for the receipt
    /// `witness` issued for the checkpoint at `size`, filed under `url`.
    fn issued_for(witness: &ContinuityWitness, url: &str, size: u64) -> CheckpointWitness {
        let issued = witness.issued.lock().unwrap();
        let (_, entry_hash, receipt_b64) = issued
            .iter()
            .find(|(s, _, _)| *s == size)
            .unwrap_or_else(|| panic!("no receipt issued for size {size}"));
        CheckpointWitness {
            ts_url: url.to_string(),
            entry_hash: entry_hash.clone(),
            receipt_b64: receipt_b64.clone(),
            leaf_index: 0,
            tree_size: 1,
            is_stub: false,
        }
    }

    fn hits(witness: &ContinuityWitness) -> usize {
        witness.hits.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn set(flag: &std::sync::atomic::AtomicBool, on: bool) {
        flag.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn store_a_clock_cut_registers_with_each_witness_and_keeps_the_receipts() {
        let a = continuity_witness(None);
        let b = continuity_witness(None);
        let unconfigured = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&a.url, &b.url]);
        append_entry(log.as_ref(), "one");
        let cp = state
            .reconnect(&signer(), &AnchorClient::new(&unconfigured.url))
            .unwrap()
            .unwrap();

        // The cut and its rows went in together; each witness got it once.
        assert_eq!(*a.accepted.lock().unwrap(), vec![cp.mmr_size]);
        assert_eq!(*b.accepted.lock().unwrap(), vec![cp.mmr_size]);
        assert_eq!(hits(&unconfigured), 0);
        // The returned record carries the receipts, as on the flat path,
        // each filed under the witness that issued it.
        assert_eq!(
            cp.witnesses,
            vec![
                issued_for(&a, &a.url, cp.mmr_size),
                issued_for(&b, &b.url, cp.mmr_size)
            ]
        );
        assert!(issued_by(&cp.witnesses[0], &a.key));
        assert!(issued_by(&cp.witnesses[1], &b.key));
        for url in [&a.url, &b.url] {
            let r = row(log.as_ref(), url, cp.mmr_size);
            assert_eq!(r.attempts, 1);
            assert_eq!(
                r.checkpoint,
                state.substrate.last_checkpoint_cose().unwrap()
            );
            let receipt = r.receipt.unwrap();
            assert_eq!(receipt.entry_hash_scheme.as_deref(), Some("legacy"));
            assert_eq!(receipt.entry_hash, Some(bound_entry_hash(&cp).unwrap()));
        }
        // Nothing is left to deliver: the next tick sends nothing.
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!((hits(&a), hits(&b)), (1, 1));
        assert_eq!(state.last_checkpoint().unwrap(), &cp);
    }

    fn anchor_unused() -> AnchorClient {
        AnchorClient::new("http://127.0.0.1:1")
    }

    #[test]
    fn store_an_outage_is_backfilled_in_chain_order_and_survives_reopen() {
        let witness = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        set(&witness.down, true);

        // A: a clock cut during the outage. B, C: push cuts, never sent on
        // the serving path.
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert!(a.witnesses.is_empty());
        let two = append_entry(log.as_ref(), "two");
        let b = state
            .checkpoint_covering(&two, &signer(), &anchor_unused())
            .unwrap();
        let three = append_entry(log.as_ref(), "three");
        let c = state
            .checkpoint_covering(&three, &signer(), &anchor_unused())
            .unwrap();
        let sizes = [a.mmr_size, b.checkpoint.mmr_size, c.checkpoint.mmr_size];
        assert_eq!(hits(&witness), 1, "only the clock cut was sent");

        // A tick while it is still down retries only the oldest cut: the
        // later ones wait behind it.
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), 2);
        let first = row(log.as_ref(), &witness.url, sizes[0]);
        assert_eq!(first.attempts, 2);
        assert!(first.last_error.unwrap().contains("503"));
        for size in &sizes[1..] {
            assert_eq!(row(log.as_ref(), &witness.url, *size).attempts, 0);
        }

        // A restart mid-outage resumes from the oldest undelivered cut.
        drop(state);
        let mut state = load_store(log.clone(), &[&witness.url]);
        set(&witness.down, false);
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(*witness.accepted.lock().unwrap(), sizes.to_vec());
        for size in sizes {
            let got = witness_from_row(&row(log.as_ref(), &witness.url, size)).unwrap();
            assert_eq!(got, issued_for(&witness, &witness.url, size));
        }
        assert_eq!(
            state.last_checkpoint().unwrap().witnesses,
            vec![issued_for(&witness, &witness.url, sizes[2])]
        );

        // Reopened after delivery: the receipt reads back, nothing is resent.
        drop(state);
        let mut state = load_store(log.clone(), &[&witness.url]);
        assert_eq!(
            state.last_checkpoint().unwrap().witnesses,
            vec![issued_for(&witness, &witness.url, sizes[2])]
        );
        let before = hits(&witness);
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), before);
    }

    /// Every checkpoint's receipts, read back after a restart: on the flat
    /// layout from `checkpoints.jsonl` plus its backfills.
    fn flat_receipts(dir: &Path) -> Vec<(u64, Vec<CheckpointWitness>)> {
        let path = dir.join("checkpoints.jsonl");
        let backfills = read_witness_backfills(&path);
        cll::store::read_checkpoints(&path)
            .unwrap()
            .into_iter()
            .map(|line| {
                let record: CheckpointRecord =
                    serde_json::from_value(serde_json::to_value(&line.record).unwrap()).unwrap();
                (record.mmr_size, effective_witnesses(&record, &backfills))
            })
            .collect()
    }

    /// The same, on the store path: from the witness rows.
    fn store_receipts(
        log: &dyn WitnessStateStore,
        url: &str,
        sizes: &[u64],
    ) -> Vec<(u64, Vec<CheckpointWitness>)> {
        sizes
            .iter()
            .map(|&size| {
                let got = log
                    .get_witness(url, size)
                    .unwrap()
                    .and_then(|r| witness_from_row(&r));
                (size, got.into_iter().collect())
            })
            .collect()
    }

    #[test]
    fn store_and_flat_read_back_the_same_receipts() {
        // One sequence on both layouts: a clock cut, two push cuts during an
        // outage, then the tick that backfills them.
        fn run(
            witness: &ContinuityWitness,
            mut state: CheckpointState,
            mut append: impl FnMut(&str) -> String,
        ) -> (Vec<u64>, Vec<CheckpointWitness>) {
            let anchor = anchor_unused();
            append("one");
            let a = state.reconnect(&signer(), &anchor).unwrap().unwrap();
            set(&witness.down, true);
            let two = append("two");
            let b = state.checkpoint_covering(&two, &signer(), &anchor).unwrap();
            let three = append("three");
            let c = state
                .checkpoint_covering(&three, &signer(), &anchor)
                .unwrap();
            state.tick(&signer(), &anchor).unwrap();
            set(&witness.down, false);
            state.tick(&signer(), &anchor).unwrap();
            (
                vec![a.mmr_size, b.checkpoint.mmr_size, c.checkpoint.mmr_size],
                state.last_checkpoint().unwrap().witnesses.clone(),
            )
        }

        let flat_witness = continuity_witness(None);
        let dir = tempfile::tempdir().unwrap();
        let flat = CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&flat_witness.url))
            .unwrap()
            .0;
        let (flat_sizes, flat_live) =
            run(&flat_witness, flat, |seed| write_capsule(dir.path(), seed));

        let store_witness = continuity_witness(None);
        let db_dir = tempfile::tempdir().unwrap();
        let db = db_dir.path().join("ledger.db");
        cll::log::sqlite::SqliteStore::init(&db, "test-log").unwrap();
        let log =
            std::sync::Arc::new(cll::log::sqlite::SqliteStore::open(&db, "test-log").unwrap());
        let store = load_store(log.clone(), &[&store_witness.url]);
        let (store_sizes, store_live) = run(&store_witness, store, |seed| {
            append_entry(log.as_ref(), seed)
        });

        assert_eq!(flat_sizes, store_sizes);
        // Each layout reads back, for every checkpoint, exactly the receipt
        // its witness issued: the same CheckpointWitness value.
        let expected = |w: &ContinuityWitness| -> Vec<(u64, Vec<CheckpointWitness>)> {
            flat_sizes
                .iter()
                .map(|&size| (size, vec![issued_for(w, &w.url, size)]))
                .collect()
        };
        assert_eq!(flat_receipts(dir.path()), expected(&flat_witness));
        assert_eq!(
            store_receipts(log.as_ref(), &store_witness.url, &store_sizes),
            expected(&store_witness)
        );
        assert_eq!(
            flat_live,
            vec![issued_for(&flat_witness, &flat_witness.url, flat_sizes[2])]
        );
        assert_eq!(
            store_live,
            vec![issued_for(
                &store_witness,
                &store_witness.url,
                store_sizes[2]
            )]
        );
        // And after a restart, the latest checkpoint's list too.
        let flat = CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&flat_witness.url))
            .unwrap()
            .0;
        assert_eq!(flat.last_checkpoint().unwrap().witnesses, flat_live);
        let store = load_store(log.clone(), &[&store_witness.url]);
        assert_eq!(store.last_checkpoint().unwrap().witnesses, store_live);
    }

    #[test]
    fn store_a_witness_that_already_holds_a_cut_is_closed_ahead_and_the_next_is_sent() {
        let witness = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        // The witness accepts A but its reply is lost.
        set(&witness.lose_response, true);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert!(a.witnesses.is_empty());
        set(&witness.lose_response, false);

        // The resend is refused as already held: A is closed, not retried.
        state.tick(&signer(), &anchor_unused()).unwrap();
        let closed = row(log.as_ref(), &witness.url, a.mmr_size);
        assert!(is_witness_ahead(&closed), "{closed:?}");
        assert!(closed.receipt.is_none());
        assert_eq!(closed.attempts, 2);
        let sent = hits(&witness);
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), sent, "a closed row is not resent");

        // B chains from A, which the witness holds: accepted.
        append_entry(log.as_ref(), "two");
        let b = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert_eq!(
            *witness.accepted.lock().unwrap(),
            vec![a.mmr_size, b.mmr_size]
        );
        assert_eq!(
            b.witnesses,
            vec![issued_for(&witness, &witness.url, b.mmr_size)]
        );
        // A reopen does not queue the closed row again.
        drop(state);
        let mut state = load_store(log.clone(), &[&witness.url]);
        let sent = hits(&witness);
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), sent);
    }

    #[test]
    fn store_a_witness_on_another_history_stays_held_and_retried() {
        let witness = continuity_witness(Some((1_000, "cd".repeat(32))));
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        state.tick(&signer(), &anchor_unused()).unwrap();
        let held = row(log.as_ref(), &witness.url, a.mmr_size);
        assert!(!held.permanent && held.receipt.is_none());
        assert_eq!(held.attempts, 2);
        assert!(held.last_error.unwrap().contains("new log id"));
        assert!(witness.accepted.lock().unwrap().is_empty());
    }

    #[test]
    fn store_a_held_witness_never_holds_another() {
        let down = continuity_witness(None);
        let healthy = continuity_witness(None);
        set(&down.down, true);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&down.url, &healthy.url]);
        let mut sizes = Vec::new();
        for seed in ["one", "two", "three"] {
            let id = append_entry(log.as_ref(), seed);
            sizes.push(
                state
                    .checkpoint_covering(&id, &signer(), &anchor_unused())
                    .unwrap()
                    .checkpoint
                    .mmr_size,
            );
        }
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(*healthy.accepted.lock().unwrap(), sizes);
        assert_eq!(
            hits(&down),
            1,
            "the down witness was sent its oldest cut only"
        );
        assert_eq!(
            state.last_checkpoint().unwrap().witnesses,
            vec![issued_for(&healthy, &healthy.url, sizes[2])]
        );
    }

    #[test]
    fn store_a_permanent_row_from_another_runner_holds_only_its_witness() {
        let stuck = continuity_witness(None);
        let other = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&stuck.url, &other.url]);
        let one = append_entry(log.as_ref(), "one");
        let a = state
            .checkpoint_covering(&one, &signer(), &anchor_unused())
            .unwrap();
        let size = a.checkpoint.mmr_size;
        let r = row(log.as_ref(), &stuck.url, size);
        log.commit_witness(
            r.attempts,
            &WitnessState {
                attempts: r.attempts + 1,
                permanent: true,
                last_error: Some("invalid signature".into()),
                ..r
            },
        )
        .unwrap();
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&stuck), 0);
        assert_eq!(*other.accepted.lock().unwrap(), vec![size]);
        // Its later cuts are held too, never sent past the stuck one.
        append_entry(log.as_ref(), "two");
        state.reconnect(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&stuck), 0);
        assert_eq!(other.accepted.lock().unwrap().len(), 2);
    }

    #[test]
    fn store_a_re_added_witness_is_caught_up_from_another_witnesss_rows() {
        let w1 = continuity_witness(None);
        let w2 = continuity_witness(None);
        let log = memory_log();
        // A: both witnesses.
        let mut state = load_store(log.clone(), &[&w1.url, &w2.url]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        // B: w2 is not configured, so it has no row at B.
        drop(state);
        let mut state = load_store(log.clone(), &[&w1.url]);
        append_entry(log.as_ref(), "two");
        let b = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        // C: w2 is back; C chains from B, which w2 never saw.
        drop(state);
        let mut state = load_store(log.clone(), &[&w1.url, &w2.url]);
        append_entry(log.as_ref(), "three");
        let c = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();

        assert_eq!(
            *w2.accepted.lock().unwrap(),
            vec![a.mmr_size, b.mmr_size, c.mmr_size],
            "B was read from w1's row and sent before C"
        );
        assert!(log.get_witness(&w2.url, b.mmr_size).unwrap().is_none());
        assert_eq!(
            c.witnesses,
            vec![
                issued_for(&w1, &w1.url, c.mmr_size),
                issued_for(&w2, &w2.url, c.mmr_size)
            ]
        );
    }

    #[test]
    fn store_catch_up_reads_a_cut_from_a_witness_no_longer_configured() {
        let w1 = continuity_witness(None);
        let w2 = continuity_witness(None);
        let log = memory_log();
        // A: both. B: only w1. C: only w2, so B is only in w1's row and w1
        // is not configured when w2 needs it.
        let mut state = load_store(log.clone(), &[&w1.url, &w2.url]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        drop(state);
        let mut state = load_store(log.clone(), &[&w1.url]);
        append_entry(log.as_ref(), "two");
        let b = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        drop(state);
        let w1_hits = hits(&w1);
        let mut state = load_store(log.clone(), &[&w2.url]);
        append_entry(log.as_ref(), "three");
        let c = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert_eq!(
            *w2.accepted.lock().unwrap(),
            vec![a.mmr_size, b.mmr_size, c.mmr_size]
        );
        assert_eq!(
            hits(&w1),
            w1_hits,
            "an unconfigured witness is never sent anything"
        );
    }

    #[test]
    fn store_catch_up_leaves_a_closed_row_as_it_is() {
        let witness = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        // B is accepted but its reply is lost, so B's row is closed ahead.
        set(&witness.lose_response, true);
        append_entry(log.as_ref(), "two");
        let b = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        set(&witness.lose_response, false);
        state.tick(&signer(), &anchor_unused()).unwrap();
        let closed = row(log.as_ref(), &witness.url, b.mmr_size);
        assert!(is_witness_ahead(&closed));
        // The witness is restored to A. C chains from B: catch-up resends B
        // from its closed row, then C.
        *witness.tip.lock().unwrap() = Some((a.mmr_size, a.root.clone()));
        append_entry(log.as_ref(), "three");
        let c = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert_eq!(
            *witness.accepted.lock().unwrap(),
            vec![a.mmr_size, b.mmr_size, b.mmr_size, c.mmr_size]
        );
        assert_eq!(row(log.as_ref(), &witness.url, b.mmr_size), closed);
        assert_eq!(
            c.witnesses,
            vec![issued_for(&witness, &witness.url, c.mmr_size)]
        );
    }

    /// A CLL backend whose `commit_witness` fails while `fail` is set.
    struct FailingCommits {
        inner: MemoryLog,
        fail: std::sync::atomic::AtomicBool,
    }

    impl cll::log::EntrySource for FailingCommits {
        fn scan_entries(
            &self,
            after_seq: u64,
            limit: usize,
        ) -> cll::log::Result<Vec<cll::log::Entry>> {
            self.inner.scan_entries(after_seq, limit)
        }
    }

    impl CheckpointStateStore for FailingCommits {
        fn load_cll(&self) -> cll::log::Result<cll::log::State> {
            self.inner.load_cll()
        }

        fn commit_cll(
            &self,
            expected_size: u64,
            expected_checkpoint: Option<&[u8]>,
            next: &cll::log::State,
        ) -> cll::log::Result<()> {
            self.inner
                .commit_cll(expected_size, expected_checkpoint, next)
        }
    }

    impl WitnessStateStore for FailingCommits {
        fn pending_witnesses(
            &self,
            now: Timestamp,
            limit: usize,
        ) -> cll::log::Result<Vec<WitnessState>> {
            self.inner.pending_witnesses(now, limit)
        }

        fn pending_witnesses_for(
            &self,
            id: &str,
            now: Timestamp,
            limit: usize,
        ) -> cll::log::Result<Vec<WitnessState>> {
            self.inner.pending_witnesses_for(id, now, limit)
        }

        fn get_witness(&self, id: &str, size: u64) -> cll::log::Result<Option<WitnessState>> {
            self.inner.get_witness(id, size)
        }

        fn commit_witness(&self, expected: u32, next: &WitnessState) -> cll::log::Result<()> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(cll::log::Error::new(
                    cll::log::ErrorCode::Storage,
                    "injected commit failure",
                ));
            }
            self.inner.commit_witness(expected, next)
        }
    }

    #[test]
    fn store_a_failed_row_commit_stops_the_pass_and_the_next_pass_rereads_the_row() {
        let witness = continuity_witness(None);
        let inner = memory_log();
        let log = std::sync::Arc::new(FailingCommits {
            inner: inner.clone(),
            fail: std::sync::atomic::AtomicBool::new(true),
        });
        let mut state = load_store(log.clone(), &[&witness.url]);
        // A is accepted, but its receipt cannot be recorded: the row stays
        // open and queued, and B (a push cut) is not sent past it.
        append_entry(inner.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert!(a.witnesses.is_empty());
        let two = append_entry(inner.as_ref(), "two");
        let b = state
            .checkpoint_covering(&two, &signer(), &anchor_unused())
            .unwrap();
        let b = b.checkpoint.mmr_size;
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(*witness.accepted.lock().unwrap(), vec![a.mmr_size]);
        let open = row(inner.as_ref(), &witness.url, a.mmr_size);
        assert!(open.receipt.is_none() && !open.permanent);
        assert_eq!(row(inner.as_ref(), &witness.url, b).attempts, 0);

        // Another runner records A's receipt meanwhile: the next pass reads
        // it, pops A without resending it, and sends B.
        let sent = hits(&witness);
        let issued = issued_for(&witness, &witness.url, a.mmr_size);
        inner
            .commit_witness(
                open.attempts,
                &WitnessState {
                    attempts: open.attempts + 1,
                    receipt: Some(WitnessReceiptState {
                        bytes: {
                            use base64::Engine;
                            base64::engine::general_purpose::STANDARD
                                .decode(&issued.receipt_b64)
                                .unwrap()
                        },
                        entry_hash: Some(issued.entry_hash.clone()),
                        entry_hash_scheme: Some("legacy".into()),
                        leaf_index: Some(0),
                        tree_size: Some(1),
                    }),
                    ..open
                },
            )
            .unwrap();
        log.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), sent + 1, "only B was sent");
        assert_eq!(*witness.accepted.lock().unwrap(), vec![a.mmr_size, b]);
        assert!(row(inner.as_ref(), &witness.url, b).receipt.is_some());
    }

    #[test]
    fn store_a_refused_receipt_during_catch_up_leaves_the_row_open() {
        let witness = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        // B and C: push cuts. C's row gets a receipt from elsewhere, so after
        // a reopen B is open but behind a closed row, and not queued.
        let two = append_entry(log.as_ref(), "two");
        let b = state
            .checkpoint_covering(&two, &signer(), &anchor_unused())
            .unwrap()
            .checkpoint
            .mmr_size;
        let three = append_entry(log.as_ref(), "three");
        let c = state
            .checkpoint_covering(&three, &signer(), &anchor_unused())
            .unwrap()
            .checkpoint
            .mmr_size;
        let c_row = row(log.as_ref(), &witness.url, c);
        log.commit_witness(
            c_row.attempts,
            &WitnessState {
                attempts: c_row.attempts + 1,
                receipt: Some(WitnessReceiptState {
                    bytes: b"elsewhere".to_vec(),
                    ..WitnessReceiptState::default()
                }),
                ..c_row
            },
        )
        .unwrap();
        drop(state);
        let mut state = load_store(log.clone(), &[&witness.url]);

        // D: the witness is still at A, so catch-up sends B, whose receipt
        // the client refuses. B stays open (a failed attempt, not a hold)
        // and D is not recorded.
        set(&witness.garble_receipt, true);
        append_entry(log.as_ref(), "four");
        let d = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert_eq!(*witness.accepted.lock().unwrap(), vec![a.mmr_size, b]);
        let open = row(log.as_ref(), &witness.url, b);
        assert!(!open.permanent && open.receipt.is_none());
        assert!(row(log.as_ref(), &witness.url, d.mmr_size)
            .receipt
            .is_none());
    }

    #[test]
    fn store_a_cut_chained_from_a_checkpoint_without_rows_is_accepted() {
        // A migrated node: the CLL state starts from a checkpoint the
        // witness already holds (here A, cut with no witness configured).
        let log = memory_log();
        let mut state = load_store(log.clone(), &[]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert!(log.load_cll().unwrap().witnesses.is_empty());
        let witness = continuity_witness(Some((a.mmr_size, a.root.clone())));

        drop(state);
        let mut state = load_store(log.clone(), &[&witness.url]);
        append_entry(log.as_ref(), "two");
        let b = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert_eq!(*witness.accepted.lock().unwrap(), vec![b.mmr_size]);
        assert_eq!(b.witnesses.len(), 1);
    }

    #[test]
    fn store_a_receipt_is_kept_as_returned() {
        let r = WitnessState {
            witness_id: "w".into(),
            checkpoint_size: 1,
            checkpoint: vec![1],
            attempts: 0,
            next_attempt_at: Timestamp::now(),
            receipt: None,
            permanent: false,
            last_error: None,
        };
        let receipt = Receipt {
            bytes: b"stub".to_vec(),
            entry_hash: "ab".repeat(32),
            entry_hash_scheme: "legacy".into(),
            leaf_index: 0,
            tree_size: 1,
        };
        // An entry_hash not bound to the row's checkpoint is kept, as inline.
        let kept = receipt_for(&r, &receipt);
        assert_eq!(kept.bytes, b"stub");
        assert_eq!(
            kept.entry_hash.as_deref(),
            Some(receipt.entry_hash.as_str())
        );
        assert_eq!(kept.entry_hash_scheme.as_deref(), Some("legacy"));
        assert_eq!((kept.leaf_index, kept.tree_size), (Some(0), Some(1)));
        let witness = witness_from_receipt("https://w.example", &receipt);
        assert_eq!(witness.receipt_b64, "c3R1Yg==");
        assert_eq!(witness.ts_url, "https://w.example");
    }

    #[test]
    fn store_a_receipt_a_row_cannot_hold_is_a_failed_attempt_not_a_hold() {
        let witness = continuity_witness(None);
        set(&witness.garble_receipt, true);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert!(a.witnesses.is_empty());
        // The CLL client refuses the receipt; the row stays due with the
        // reason, and the witness is not held (a refusal is not always the
        // witness's: an oversized 503 reads the same).
        let failed = row(log.as_ref(), &witness.url, a.mmr_size);
        assert!(!failed.permanent && failed.receipt.is_none());
        assert_eq!(failed.attempts, 1);
        assert!(failed
            .last_error
            .unwrap()
            .contains("invalid receipt base64"));
        // The witness did accept that checkpoint, so once it answers well the
        // next pass is refused as already held (409): the row closes as
        // witness-ahead with no receipt, and the next cut is delivered.
        set(&witness.garble_receipt, false);
        append_entry(log.as_ref(), "two");
        let b = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        let ahead = row(log.as_ref(), &witness.url, a.mmr_size);
        assert!(ahead.receipt.is_none() && is_witness_ahead(&ahead));
        assert_eq!(b.witnesses.len(), 1);
    }

    #[test]
    fn store_closing_rows_ahead_stops_at_a_held_row() {
        let witness = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&witness.url]);
        set(&witness.down, true);
        let one = append_entry(log.as_ref(), "one");
        let a = state
            .checkpoint_covering(&one, &signer(), &anchor_unused())
            .unwrap()
            .checkpoint;
        let two = append_entry(log.as_ref(), "two");
        let b = state
            .checkpoint_covering(&two, &signer(), &anchor_unused())
            .unwrap()
            .checkpoint;
        // Another runner held B; the witness already holds B anyway.
        let b_row = row(log.as_ref(), &witness.url, b.mmr_size);
        let held = WitnessState {
            attempts: b_row.attempts + 1,
            permanent: true,
            last_error: Some("invalid signature".into()),
            ..b_row
        };
        log.commit_witness(held.attempts - 1, &held).unwrap();
        *witness.tip.lock().unwrap() = Some((b.mmr_size, b.root.clone()));
        set(&witness.down, false);

        // Sending A is refused as already held: A is closed, B still holds.
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert!(is_witness_ahead(&row(
            log.as_ref(),
            &witness.url,
            a.mmr_size
        )));
        assert_eq!(row(log.as_ref(), &witness.url, b.mmr_size), held);
        let sent = hits(&witness);
        append_entry(log.as_ref(), "three");
        state.reconnect(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), sent, "the live pass holds at B");
        drop(state);
        let mut state = load_store(log.clone(), &[&witness.url]);
        state.tick(&signer(), &anchor_unused()).unwrap();
        assert_eq!(hits(&witness), sent, "and so does a reopen");
    }

    #[test]
    fn store_a_witness_url_that_cannot_key_a_row_is_refused_by_name() {
        let url = "https://witness.example/?log=1";
        let err =
            CheckpointState::load_log(memory_log(), "test-log", witnessed_by(&[url]), &[&signer()])
                .err()
                .unwrap();
        assert!(err.to_string().contains(url), "{err}");
        let twice = "https://witness.example";
        let err = CheckpointState::load_log(
            memory_log(),
            "test-log",
            witnessed_by(&[twice, "https://other.example", twice]),
            &[&signer()],
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("configured twice"), "{err}");
    }

    #[test]
    fn store_last_error_is_cut_on_a_char_boundary() {
        let long = "é".repeat(MAX_REASON_BYTES);
        let cut = row_error(&long);
        assert!(cut.len() <= MAX_REASON_BYTES);
        assert!(long.starts_with(&cut));
        assert_eq!(row_error("short"), "short");
    }
    // -- witness delivery outside the caller's lock ----------------------------

    fn queued(state: &CheckpointState, url: &str) -> Vec<u64> {
        let Source::Log { witness_queues, .. } = &state.source else {
            panic!("a store state");
        };
        witness_queues
            .iter()
            .find(|(id, _)| id == url)
            .map(|(_, q)| q.iter().copied().collect())
            .unwrap()
    }

    #[test]
    fn a_witness_delivery_can_cross_threads() {
        fn is_send<T: Send + 'static>() {}
        is_send::<WitnessDelivery>();
    }

    /// A witness that accepts connections and never answers: it reports each
    /// one on `accepted` and holds it open until `release` is dropped.
    fn silent_witness() -> (
        String,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (accepted_tx, accepted) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                held.push(stream);
                let _ = accepted_tx.send(());
                // Hold every connection until the test lets go.
                if release_rx.recv().is_err() {
                    return;
                }
                held.clear();
            }
        });
        (url, accepted, release)
    }

    /// The bar for the unreachable witness: while a delivery is stuck in its
    /// round trip, the caller's lock stays free, so a push-time cut and a
    /// coverage lookup return at once, and the cut they make is queued behind
    /// the failed one.
    #[test]
    fn store_an_unanswering_witness_does_not_hold_the_state_lock() {
        let (url, accepted, release) = silent_witness();
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&url]);
        state.set_inline_witness_delivery(false);
        append_entry(log.as_ref(), "one");
        let anchor = AnchorClient::new(&url);
        let first = state.reconnect(&signer(), &anchor).unwrap().unwrap();
        let second_id = append_entry(log.as_ref(), "two");
        let shared = std::sync::Arc::new(std::sync::Mutex::new(state));

        let worker = {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let mut delivery = shared.lock().unwrap().take_witness_delivery().unwrap();
                delivery.run();
                shared.lock().unwrap().finish_witness_delivery(delivery)
            })
        };
        accepted
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the witness was sent the cut");

        // The witness holds the request open: the lock is free for serving.
        // (Let go after 3 s regardless, so a regression fails the bound
        // below instead of hanging the test.)
        let release = std::sync::Arc::new(std::sync::Mutex::new(Some(release)));
        let backstop = release.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            backstop.lock().unwrap().take();
        });
        let started = Instant::now();
        let coverage = shared
            .lock()
            .unwrap()
            .checkpoint_covering(&second_id, &signer(), &anchor)
            .unwrap();
        assert!(coverage.cut_new);
        assert!(shared
            .lock()
            .unwrap()
            .existing_coverage(&second_id)
            .unwrap()
            .is_some());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "serving waited {:?} behind a witness delivery",
            started.elapsed()
        );

        release.lock().unwrap().take();
        assert!(!worker.join().unwrap(), "no receipt came back");
        let state = shared.lock().unwrap();
        let sizes = queued(&state, &url);
        assert_eq!(sizes.len(), 2, "the failed cut and the new one stay queued");
        assert_eq!(sizes[0], first.mmr_size);
        let failed = row(log.as_ref(), &url, first.mmr_size);
        assert!(failed.receipt.is_none() && !failed.permanent);
        assert_eq!(failed.attempts, 1);
    }

    #[test]
    fn store_a_split_delivery_sends_in_order_and_keeps_a_cut_made_meanwhile() {
        let a = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&a.url]);
        state.set_inline_witness_delivery(false);
        let anchor = AnchorClient::new(&a.url);
        append_entry(log.as_ref(), "one");
        let first = state.reconnect(&signer(), &anchor).unwrap().unwrap();
        assert!(first.witnesses.is_empty(), "a cut with no inline delivery");
        assert_eq!(hits(&a), 0);

        let mut d = state.take_witness_delivery().expect("a cut is queued");
        // One pass at a time: no second take, no inline pass, no sends.
        assert!(state.take_witness_delivery().is_none());
        assert!(!state.retry_pending_witnesses(&anchor));
        assert_eq!(hits(&a), 0);

        let second_id = append_entry(log.as_ref(), "two");
        state
            .checkpoint_covering(&second_id, &signer(), &anchor)
            .unwrap();
        d.run();
        assert!(state.finish_witness_delivery(d));
        let latest = state.substrate.last_checkpoint().unwrap().mmr_size;
        assert_eq!(*a.accepted.lock().unwrap(), vec![first.mmr_size]);
        assert_eq!(queued(&state, &a.url), vec![latest]);

        // The next round delivers the cut made meanwhile, after its predecessor.
        let mut d = state.take_witness_delivery().unwrap();
        d.run();
        assert!(state.finish_witness_delivery(d));
        assert_eq!(*a.accepted.lock().unwrap(), vec![first.mmr_size, latest]);
        assert!(queued(&state, &a.url).is_empty());
        assert_eq!(
            state.substrate.last_checkpoint().unwrap().witnesses.len(),
            1
        );
        assert!(state.take_witness_delivery().is_none(), "nothing left");
    }

    #[test]
    fn store_a_dropped_delivery_frees_the_state_and_loses_nothing() {
        let a = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&a.url]);
        state.set_inline_witness_delivery(false);
        let anchor = AnchorClient::new(&a.url);
        append_entry(log.as_ref(), "one");
        let cp = state.reconnect(&signer(), &anchor).unwrap().unwrap();

        drop(state.take_witness_delivery().unwrap());
        assert_eq!(queued(&state, &a.url), vec![cp.mmr_size]);
        let mut d = state
            .take_witness_delivery()
            .expect("the guard was cleared");
        d.run();
        // A delivery that ran but was dropped unfinished leaves the row
        // delivered; the next pass skips it without a second send.
        drop(d);
        assert_eq!(hits(&a), 1);
        assert!(!state.retry_pending_witnesses(&anchor));
        assert_eq!(hits(&a), 1);
        assert!(queued(&state, &a.url).is_empty());
    }

    #[test]
    fn store_a_tick_leaves_delivery_to_the_caller_when_inline_is_off() {
        let a = continuity_witness(None);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&a.url]);
        let anchor = AnchorClient::new(&a.url);
        append_entry(log.as_ref(), "one");
        state.set_inline_witness_delivery(false);
        state.reconnect(&signer(), &anchor).unwrap().unwrap();
        state.tick(&signer(), &anchor).unwrap();
        assert_eq!(hits(&a), 0);
        state.set_inline_witness_delivery(true);
        state.tick(&signer(), &anchor).unwrap();
        assert_eq!(hits(&a), 1, "inline delivery sends what was left queued");
    }

    /// `witness_from_row`: a row with a receipt is the checkpoint's witness
    /// entry, a row without one is none.
    #[test]
    fn witness_from_row_maps_a_receipt_and_skips_a_row_without_one() {
        use cll::log::{Timestamp, WitnessReceiptState, WitnessState};
        let mut row = WitnessState {
            witness_id: "https://witness.example".into(),
            checkpoint_size: 7,
            checkpoint: vec![1, 2, 3],
            attempts: 1,
            next_attempt_at: Timestamp::from_unix_millis(0),
            receipt: None,
            permanent: false,
            last_error: None,
        };
        assert!(witness_from_row(&row).is_none());
        row.receipt = Some(WitnessReceiptState {
            bytes: vec![9, 9],
            entry_hash: Some("ab".repeat(32)),
            leaf_index: Some(4),
            tree_size: Some(8),
            ..WitnessReceiptState::default()
        });
        let w = witness_from_row(&row).unwrap();
        assert_eq!(w.ts_url, "https://witness.example");
        assert_eq!(w.entry_hash, "ab".repeat(32));
        assert_eq!(w.receipt_b64, "CQk=");
        assert_eq!((w.leaf_index, w.tree_size, w.is_stub), (4, 8, false));

        // As the log's own witness record, member for member, and back.
        let log: cll::checkpoint::WitnessRecord = w.clone().into();
        assert_eq!(
            serde_json::to_value(&log).unwrap(),
            serde_json::to_value(&w).unwrap()
        );
        assert_eq!(crate::substrate::CheckpointWitness::from(log), w);
        let stub = crate::substrate::CheckpointWitness {
            is_stub: true,
            ..w.clone()
        };
        let log: cll::checkpoint::WitnessRecord = stub.clone().into();
        assert!(log.is_stub);
        assert_eq!(crate::substrate::CheckpointWitness::from(log), stub);
    }
    // --- SCRAPI Transparency Service entries (`scrapi+http(s)://`) --------

    /// RFC 9162 MTH of `entries`.
    fn scrapi_tree_hash(entries: &[[u8; 32]]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let node = |prefix: u8, parts: &[&[u8]]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update([prefix]);
            parts.iter().for_each(|p| h.update(p));
            h.finalize().into()
        };
        if entries.len() == 1 {
            return node(0, &[&entries[0]]);
        }
        let k = 1usize << (usize::BITS - 1 - (entries.len() - 1).leading_zeros());
        node(
            1,
            &[
                &scrapi_tree_hash(&entries[..k]),
                &scrapi_tree_hash(&entries[k..]),
            ],
        )
    }

    /// A SCRAPI receipt for `entry`, at index 2 of a three-entry tree,
    /// signed with EdDSA under `key`.
    fn scrapi_receipt(key: &ed25519_dalek::SigningKey, entry: [u8; 32]) -> Vec<u8> {
        use coset::cbor::value::Value as Cbor;
        let cbor = |v: Cbor| {
            let mut out = Vec::new();
            coset::cbor::ser::into_writer(&v, &mut out).unwrap();
            out
        };
        // {1: -8 (EdDSA), 395: 1 (RFC9162_SHA256)}
        let protected = [0xa2u8, 0x01, 0x27, 0x19, 0x01, 0x8b, 0x01];
        let entries = [[0xa0u8; 32], [0xa1; 32], entry];
        let proof = cbor(Cbor::Array(vec![
            Cbor::Integer(3.into()),
            Cbor::Integer(2.into()),
            Cbor::Array(vec![Cbor::Bytes(scrapi_tree_hash(&entries[..2]).to_vec())]),
        ]));
        let sig_structure = cbor(Cbor::Array(vec![
            Cbor::Text("Signature1".into()),
            Cbor::Bytes(protected.to_vec()),
            Cbor::Bytes(Vec::new()),
            Cbor::Bytes(scrapi_tree_hash(&entries).to_vec()),
        ]));
        cbor(Cbor::Tag(
            18,
            Box::new(Cbor::Array(vec![
                Cbor::Bytes(protected.to_vec()),
                Cbor::Map(vec![(
                    Cbor::Integer(396.into()),
                    Cbor::Map(vec![(
                        Cbor::Integer((-1).into()),
                        Cbor::Array(vec![Cbor::Bytes(proof)]),
                    )]),
                )]),
                Cbor::Null,
                Cbor::Bytes(
                    ed25519_dalek::Signer::sign(key, &sig_structure)
                        .to_bytes()
                        .to_vec(),
                ),
            ])),
        ))
    }

    /// A local SCRAPI Transparency Service: `POST /entries` registers the
    /// statement and answers 201 with a COSE receipt over SHA-256 of the
    /// statement octets. No other host is ever contacted.
    struct ScrapiStub {
        /// `http://127.0.0.1:port`, the base URL.
        url: String,
        /// Every statement posted, in order.
        statements: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl ScrapiStub {
        /// The witness-list entry that selects this service.
        fn entry(&self) -> String {
            format!("scrapi+{}", self.url)
        }
    }

    fn scrapi_stub() -> ScrapiStub {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = statements.clone();
        let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, len) = loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break (0, 0);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..at]).to_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        if buf.len() >= at + 4 + len {
                            break (at + 4, len);
                        }
                    }
                };
                if head_end == 0 {
                    continue;
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                if !head.starts_with("POST /entries ") {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    continue;
                }
                let statement = buf[head_end..head_end + len].to_vec();
                let entry: [u8; 32] = {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(&statement).into()
                };
                seen.lock().unwrap().push(statement);
                let receipt = scrapi_receipt(&key, entry);
                let _ = write!(
                    stream,
                    "HTTP/1.1 201 Created\r\nContent-Type: application/cose\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    receipt.len()
                );
                let _ = stream.write_all(&receipt);
            }
        });
        ScrapiStub { url, statements }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn scrapi_entry_selects_the_scrapi_client_and_other_entries_do_not() {
        let scrapi = client_for("scrapi+https://ts.example/base").unwrap();
        assert!(matches!(scrapi, WitnessClient::Scrapi(_)));
        assert_eq!(scrapi.endpoint(), "https://ts.example/base/entries");
        let http = client_for("https://w.example").unwrap();
        assert!(matches!(http, WitnessClient::Http(_)));
        // Only scrapi+http(s) selects SCRAPI: another scheme behind the
        // prefix is not stripped, and fails as a /checkpoints entry does.
        assert!(client_for("scrapi+ftp://ts.example").is_err());
        assert!(client_for("scrapi+").is_err());
        assert!(client_for("SCRAPI+https://ts.example").is_err());
        // A SCRAPI base URL the client refuses (a query) is an error too.
        assert!(client_for("scrapi+https://ts.example/?q=1").is_err());
    }

    #[test]
    fn a_scrapi_witness_registers_the_checkpoint_and_its_receipt_binds_to_the_cose() {
        let stub = scrapi_stub();
        let entry = stub.entry();
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&entry)).unwrap();
        write_capsule(dir.path(), "one");
        state.sync().unwrap();
        let cp = state
            .checkpoint_now(&signer(), &AnchorClient::new("http://127.0.0.1:1"), true)
            .unwrap();

        assert!(state.pending_witness_urls.is_empty());
        // Sent the statement exactly as signed, once.
        let cose = state.substrate.last_checkpoint_cose().unwrap().to_vec();
        assert_eq!(*stub.statements.lock().unwrap(), vec![cose.clone()]);
        // Filed under the entry as configured, the prefix included.
        assert_eq!(cp.witnesses.len(), 1);
        assert_eq!(cp.witnesses[0].ts_url, entry);
        assert_eq!(cp.witnesses[0].entry_hash, sha256_hex(&cose));
    }

    #[test]
    fn a_late_scrapi_receipt_is_backfilled_bound_by_the_cose_and_read_back_after_a_restart() {
        let stub = scrapi_stub();
        let entry = stub.entry();
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&entry)).unwrap();
        write_capsule(dir.path(), "one");
        state.sync().unwrap();
        // Cut without registering, then register late: the receipt arrives
        // after the checkpoint's line was written.
        let cp = state
            .checkpoint_now(&signer(), &AnchorClient::new("http://127.0.0.1:1"), false)
            .unwrap();
        assert!(cp.witnesses.is_empty());
        state.pending_witness_urls = vec![entry.clone()];
        assert!(state.retry_pending_witnesses(&AnchorClient::new("http://127.0.0.1:1")));
        let cose = state.substrate.last_checkpoint_cose().unwrap().to_vec();
        assert_eq!(*stub.statements.lock().unwrap(), vec![cose.clone()]);

        let path = dir.path().join("checkpoints.jsonl");
        let backfills = read_witness_backfills(&path);
        assert_eq!(backfills.len(), 1);
        assert_eq!(backfills[0].witness.ts_url, entry);
        assert_eq!(backfills[0].witness.entry_hash, sha256_hex(&cose));
        // Bound by the COSE, and only when the COSE is known.
        let merged = effective_witnesses_with_cose(&cp, Some(&cose), &backfills);
        assert_eq!(merged.len(), 1);
        assert!(effective_witnesses(&cp, &backfills).is_empty());
        let (_, ignored) = effective_witnesses_noting_cose(&cp, Some(&cose), &backfills);
        assert!(ignored.is_empty(), "{ignored:?}");

        // A restart reads it back.
        drop(state);
        let (reopened, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&entry)).unwrap();
        let again = reopened.last_checkpoint().unwrap();
        assert_eq!(again.witnesses.len(), 1);
        assert_eq!(again.witnesses[0].ts_url, entry);
    }

    #[test]
    fn a_scrapi_receipt_for_another_checkpoint_is_dropped_and_digest_binding_stays_for_checkpoints_witnesses(
    ) {
        let stub = scrapi_stub();
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _) =
            CheckpointState::load(dir.path(), "test-log", witnessed_cfg(&stub.entry())).unwrap();
        write_capsule(dir.path(), "one");
        state.sync().unwrap();
        let cp = state
            .checkpoint_now(&signer(), &AnchorClient::new("http://127.0.0.1:1"), true)
            .unwrap();
        let cose = state.substrate.last_checkpoint_cose().unwrap().to_vec();
        let bare = CheckpointRecord {
            witnesses: Vec::new(),
            ..cp.clone()
        };
        let scrapi_backfill = |entry_hash: String| WitnessBackfill {
            mmr_size: cp.mmr_size,
            root: cp.root.clone(),
            witness: CheckpointWitness {
                entry_hash,
                ..cp.witnesses[0].clone()
            },
        };
        // The digest-style hash a /checkpoints witness would return does not
        // bind a SCRAPI entry, and an unrelated hash neither.
        let digest_style = bound_entry_hash(&bare).unwrap();
        for wrong in [digest_style.clone(), "ab".repeat(32)] {
            let (merged, ignored) =
                effective_witnesses_noting_cose(&bare, Some(&cose), &[scrapi_backfill(wrong)]);
            assert!(merged.is_empty());
            assert_eq!(ignored.len(), 1);
        }
        // The same digest-style hash under a /checkpoints URL, which carries
        // no scheme of its own, still binds: legacy backfills are unchanged.
        let legacy = WitnessBackfill {
            mmr_size: cp.mmr_size,
            root: cp.root.clone(),
            witness: CheckpointWitness {
                ts_url: "https://w.example".into(),
                entry_hash: digest_style,
                ..cp.witnesses[0].clone()
            },
        };
        let (merged, ignored) = effective_witnesses_noting_cose(&bare, Some(&cose), &[legacy]);
        assert_eq!(merged.len(), 1);
        assert!(ignored.is_empty());
    }

    #[test]
    fn a_scrapi_and_a_checkpoints_witness_are_each_delivered_to() {
        let scrapi = scrapi_stub();
        let witness = continuity_witness(None);
        let dir = tempfile::tempdir().unwrap();
        let cfg = CheckpointCadenceConfig {
            cadence_entries: 100,
            cadence_seconds: 300,
            witness_urls: vec![scrapi.entry(), witness.url.clone()],
            pad_bucket: 0,
        };
        let (mut state, _) = CheckpointState::load(dir.path(), "test-log", cfg).unwrap();
        write_capsule(dir.path(), "one");
        state.sync().unwrap();
        let cp = state
            .checkpoint_now(&signer(), &AnchorClient::new("http://127.0.0.1:1"), true)
            .unwrap();
        assert!(state.pending_witness_urls.is_empty());
        assert_eq!(scrapi.statements.lock().unwrap().len(), 1);
        assert_eq!(*witness.accepted.lock().unwrap(), vec![cp.mmr_size]);
        let urls: Vec<&str> = cp.witnesses.iter().map(|w| w.ts_url.as_str()).collect();
        assert_eq!(urls, vec![scrapi.entry().as_str(), witness.url.as_str()]);
    }

    #[test]
    fn store_a_scrapi_witness_gets_its_rows_and_the_receipt_is_bound_by_the_cose() {
        let stub = scrapi_stub();
        // Rows are keyed `scrapi:`, since `+` cannot key a CLL witness row.
        let entry = stub.entry().replacen("scrapi+", "scrapi:", 1);
        let log = memory_log();
        let mut state = load_store(log.clone(), &[&stub.entry()]);
        append_entry(log.as_ref(), "one");
        let a = state
            .reconnect(&signer(), &anchor_unused())
            .unwrap()
            .unwrap();
        assert_eq!(a.witnesses.len(), 1);
        assert_eq!(a.witnesses[0].ts_url, entry);
        let delivered = row(log.as_ref(), &entry, a.mmr_size);
        let receipt = delivered.receipt.expect("the row holds the SCRAPI receipt");
        assert_eq!(receipt.entry_hash_scheme, None);
        assert_eq!(
            receipt.entry_hash.as_deref(),
            Some(sha256_hex(&delivered.checkpoint).as_str())
        );
        assert_eq!(
            *stub.statements.lock().unwrap(),
            vec![delivered.checkpoint.clone()]
        );
    }

    #[test]
    fn store_receipt_for_binds_a_scrapi_receipt_by_the_cose_and_a_checkpoints_one_by_the_digest() {
        let cose = {
            let dir = tempfile::tempdir().unwrap();
            let (mut state, _) =
                CheckpointState::load(dir.path(), "test-log", witnessed_cfg("https://w.example"))
                    .unwrap();
            write_capsule(dir.path(), "one");
            state.sync().unwrap();
            state
                .checkpoint_now(&signer(), &AnchorClient::new("http://127.0.0.1:1"), false)
                .unwrap();
            state.substrate.last_checkpoint_cose().unwrap().to_vec()
        };
        let decoded = cll::checkpoint::verify_checkpoint_cose_offline(&cose)
            .decoded
            .unwrap();
        let digest_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(
                hex::decode(decoded.to_checkpoint_record().digest()).unwrap(),
            ))
        };
        let row_for = |id: &str| WitnessState {
            witness_id: id.into(),
            checkpoint_size: decoded.mmr_size,
            checkpoint: cose.clone(),
            attempts: 0,
            next_attempt_at: Timestamp::now(),
            receipt: None,
            permanent: false,
            last_error: None,
        };
        let receipt = |entry_hash: &str, scheme: &str| Receipt {
            bytes: b"stub".to_vec(),
            entry_hash: entry_hash.into(),
            entry_hash_scheme: scheme.into(),
            leaf_index: 0,
            tree_size: 1,
        };
        let warned = |id: &str, hash: &str, scheme: &str| {
            // receipt_for keeps the receipt either way; it only warns on
            // stderr, so bind is observed through the same helpers it uses.
            let row = row_for(id);
            let kept = receipt_for(&row, &receipt(hash, scheme));
            assert_eq!(kept.entry_hash.as_deref(), Some(hash));
            if scrapi_base(id).is_some() {
                bound_scrapi_entry_hash(&row.checkpoint) != hash
            } else {
                digest_hash != hash
            }
        };
        let scrapi_id = "scrapi+http://ts.example";
        assert!(!warned(scrapi_id, &sha256_hex(&cose), ""));
        assert!(warned(scrapi_id, &digest_hash, ""));
        assert!(!warned("https://w.example", &digest_hash, "legacy"));
        assert!(warned("https://w.example", &sha256_hex(&cose), "legacy"));
    }
}
