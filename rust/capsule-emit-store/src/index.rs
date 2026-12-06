//! The three index classes.
//!
//! I-D section: *Index Classes*.
//!
//! Each class makes a different claim and none substitutes for another:
//!
//! - [`OperationalIndex`]: fast local lookup, rebuildable from committed
//!   history, no trust value of its own.
//! - [`AuthenticatedIndex`]: a deterministic structure whose root is committed
//!   into the substrate, so membership, range, non-membership and
//!   completeness can be checked by a party that does not trust the store.
//! - [`DiscoveryIndex`]: approximate candidate-finding only, never proof.
//!
//! **Discovery never reaches a proof.** A discovery index answers with
//! [`Candidates`], which has no public fields and no conversion into the
//! inputs of any proof. A caller that wants a proof about a candidate must
//! look it up again through an operational or authenticated index, which is
//! the I-D's rule made into a type error:
//!
//! ```compile_fail
//! use capsule_emit_store::index::{AuthenticatedIndex, Candidates, KeyRange};
//! fn prove<I: AuthenticatedIndex>(index: &I, found: Candidates) {
//!     // A Candidates value is not a KeyRange: this does not compile.
//!     let _ = index.prove_key_range(&found);
//! }
//! ```

use crate::record::Header;
use crate::store::{CheckpointedLog, RecordSource};
use crate::substrate::SubstrateError;
use serde::{Deserialize, Serialize};

/// The fields an index sees for one committed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRecord {
    pub record_id: String,
    pub seq: u64,
    pub record_type: String,
    pub subject_ref: Option<String>,
}

/// Every committed record of a store as an index sees it, in log order: what
/// [`OperationalIndex::rebuild`] re-indexes. Each record's octets are its
/// header's JSON. Padding is a leaf but never a record, so it is left out. A
/// leaf the store cannot produce, whose octets do not recompute its committed
/// entry ([`RecordSource::entry_of`]), or whose octets are not a header, is an
/// error: an index rebuilt over a gap would claim a completeness it lacks.
pub fn committed_records(
    log: &dyn CheckpointedLog,
    records: &dyn RecordSource,
) -> Result<Vec<IndexedRecord>, SubstrateError> {
    let count = log.leaf_count()?;
    let mut out = Vec::new();
    for leaf_index in 0..count {
        let unreadable = |why: &str| SubstrateError::Record {
            leaf_index,
            why: why.to_string(),
        };
        let record = records
            .record_at(leaf_index)
            .filter(|r| r.leaf_index == leaf_index)
            .ok_or_else(|| unreadable("the store holds no record there"))?;
        if records.entry_of(&record.body).as_deref() != Some(record.digest.as_str()) {
            return Err(unreadable(
                "its octets do not recompute its committed entry",
            ));
        }
        let value: serde_json::Value = serde_json::from_slice(&record.body)
            .map_err(|e| unreadable(&format!("not JSON: {e}")))?;
        if crate::padding::is_padding(&value) {
            continue;
        }
        let header: Header =
            serde_json::from_value(value).map_err(|e| unreadable(&format!("not a header: {e}")))?;
        out.push(IndexedRecord {
            record_id: record.digest,
            seq: header.seq,
            record_type: header.record_type,
            subject_ref: header.subject_ref,
        });
    }
    Ok(out)
}

/// An operational query. Every set field must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub record_type: Option<String>,
    pub subject_ref: Option<String>,
    pub from_seq: Option<u64>,
    pub to_seq: Option<u64>,
}

impl Filter {
    /// Whether `record` satisfies every set field of this filter.
    pub fn matches(&self, record: &IndexedRecord) -> bool {
        self.record_type
            .as_ref()
            .is_none_or(|t| *t == record.record_type)
            && self
                .subject_ref
                .as_ref()
                .is_none_or(|s| record.subject_ref.as_ref() == Some(s))
            && self.from_seq.is_none_or(|from| record.seq >= from)
            && self.to_seq.is_none_or(|to| record.seq <= to)
    }
}

/// Fast local lookup (I-D *Index Classes*, 1). Rebuildable from committed
/// history at any time; a result is only as trustworthy as the store.
pub trait OperationalIndex {
    type Error;

    /// Index one newly committed record.
    fn insert(&mut self, record: &IndexedRecord) -> Result<(), Self::Error>;

    /// Record ids matching `filter`, in `seq` order.
    fn query(&self, filter: &Filter) -> Result<Vec<String>, Self::Error>;

    /// Drop everything and re-index `records` (committed history, in order).
    fn rebuild(&mut self, records: &[IndexedRecord]) -> Result<(), Self::Error>;
}

/// A committed authenticated-index root: which index, over how many keys,
/// and its root digest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexRoot {
    pub index: String,
    pub size: u64,
    pub root: String,
}

/// An inclusive key range an authenticated index is asked to prove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRange {
    pub low: String,
    pub high: String,
}

/// An authenticated answer for a [`KeyRange`]: every matching key, and the
/// proof that the list is complete under `root`. An empty `keys` with a
/// verifying proof is a non-membership proof (I-D *Three Kinds of "No"*, 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRangeAnswer<P> {
    pub root: IndexRoot,
    pub range: KeyRange,
    pub keys: Vec<String>,
    pub proof: P,
}

/// A deterministic index whose root is committed into the substrate (I-D
/// *Index Classes*, 2). Its answers are checkable against a checkpoint by a
/// party that does not trust the store.
pub trait AuthenticatedIndex {
    type Proof;
    type Error;

    /// Add one key (idempotent for a key already present).
    fn insert(&mut self, key: &str) -> Result<(), Self::Error>;

    /// The current root, as the book commits it.
    fn root(&self) -> IndexRoot;

    /// Every key in `range` plus a completeness proof.
    fn prove_key_range(&self, range: &KeyRange)
        -> Result<KeyRangeAnswer<Self::Proof>, Self::Error>;

    /// Check an answer against a root obtained independently of the store.
    fn verify_key_range(root: &IndexRoot, answer: &KeyRangeAnswer<Self::Proof>) -> bool;
}

/// Record ids a discovery index suggests. Opaque: no public fields, and no
/// proof function in this crate accepts it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    ids: Vec<String>,
}

impl Candidates {
    /// Wrap a discovery index's suggestions.
    pub fn new(ids: Vec<String>) -> Self {
        Self { ids }
    }

    /// The suggested record ids, for display or a follow-up lookup.
    pub fn suggestions(&self) -> impl Iterator<Item = &str> {
        self.ids.iter().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// Approximate discovery (I-D *Index Classes*, 3). Never proof of
/// completeness, never proof that a matched record is true.
pub trait DiscoveryIndex {
    type Error;

    fn discover(&self, query: &str) -> Result<Candidates, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(seq: u64, record_type: &str, subject: Option<&str>) -> IndexedRecord {
        IndexedRecord {
            record_id: format!("{seq:064x}"),
            seq,
            record_type: record_type.into(),
            subject_ref: subject.map(str::to_string),
        }
    }

    #[test]
    fn filter_matches_every_set_field() {
        let r = rec(5, "claim", Some("s1"));
        assert!(Filter::default().matches(&r));
        assert!(Filter {
            record_type: Some("claim".into()),
            subject_ref: Some("s1".into()),
            from_seq: Some(5),
            to_seq: Some(5),
        }
        .matches(&r));
        assert!(!Filter {
            record_type: Some("close".into()),
            ..Filter::default()
        }
        .matches(&r));
        assert!(!Filter {
            subject_ref: Some("s2".into()),
            ..Filter::default()
        }
        .matches(&r));
        assert!(!Filter {
            from_seq: Some(6),
            ..Filter::default()
        }
        .matches(&r));
        assert!(!Filter {
            to_seq: Some(4),
            ..Filter::default()
        }
        .matches(&r));
        assert!(!Filter {
            subject_ref: Some("s1".into()),
            ..Filter::default()
        }
        .matches(&rec(5, "claim", None)));
    }

    #[test]
    fn candidates_only_expose_suggestions() {
        let c = Candidates::new(vec!["a".into(), "b".into()]);
        assert_eq!(c.suggestions().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(c.len(), 2);
        assert!(Candidates::default().is_empty());
    }
}

/// The leaf hash of Go's sorted Merkle index (`SortedMerkleIndex`, RFC 9162
/// shape): `SHA-256(0x00 ‖ u32be(len key) ‖ key ‖ u32be(len id) ‖ id)`.
pub(crate) fn sorted_leaf_hash(key: &str, record_id: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update((key.len() as u32).to_be_bytes());
    h.update(key.as_bytes());
    h.update((record_id.len() as u32).to_be_bytes());
    h.update(record_id.as_bytes());
    h.finalize().into()
}

fn interior(left: &[u8], right: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The RFC 9162 Merkle tree hash over already-hashed leaves; the empty tree
/// is `SHA-256("")`.
#[cfg_attr(not(feature = "shelf"), allow(dead_code))] // outside tests, only the shelf calls it
pub(crate) fn sorted_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    match leaves.len() {
        0 => Sha256::digest(b"").into(),
        1 => leaves[0],
        n => {
            let mut k = 1;
            while k << 1 < n {
                k <<= 1;
            }
            interior(
                &sorted_merkle_root(&leaves[..k]),
                &sorted_merkle_root(&leaves[k..]),
            )
        }
    }
}

/// RFC 9162 §2.1.3.2 inclusion verification.
fn verify_audit_path(
    index: u64,
    size: u64,
    leaf: [u8; 32],
    path: &[[u8; 32]],
    root: &[u8],
) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = leaf;
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = interior(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = interior(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r.as_slice() == root
}

/// One `(key, record id)` leaf of a sorted Merkle index at `index`, with its
/// audit path in hex (Go `LeafProof`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafProof {
    pub key: String,
    pub record_id: String,
    pub index: u64,
    pub path: Vec<String>,
}

/// The complete set of leaves of a sorted Merkle index whose key lies in
/// `[lo, hi]`, contiguous from `first`, with the neighbours on either side
/// (Go `KeyRangeProof`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRangeProof {
    pub lo: String,
    pub hi: String,
    pub first: u64,
    pub matches: Vec<LeafProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<LeafProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<LeafProof>,
}

/// A key range proof that does not verify (Go `ErrInvalid`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid: {0}")]
pub struct KeyRangeError(pub String);

/// Checks one leaf proof against a committed root of a sorted Merkle index
/// (Go `VerifyLeaf`).
pub fn verify_leaf(root: &IndexRoot, proof: &LeafProof) -> Result<(), KeyRangeError> {
    let expected =
        hex::decode(&root.root).map_err(|_| KeyRangeError("index root is not hex".into()))?;
    let mut path = Vec::with_capacity(proof.path.len());
    for (i, node) in proof.path.iter().enumerate() {
        let node: [u8; 32] = hex::decode(node)
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| KeyRangeError(format!("audit path node {i}")))?;
        path.push(node);
    }
    let leaf = sorted_leaf_hash(&proof.key, &proof.record_id);
    if !verify_audit_path(proof.index, root.size, leaf, &path, &expected) {
        return Err(KeyRangeError(format!(
            "leaf {} does not verify under index root",
            proof.index
        )));
    }
    Ok(())
}

/// Checks a key range proof of a sorted Merkle index against a committed
/// root and returns the record ids it proves are exactly the leaves with
/// keys in `[lo, hi]` (Go `VerifyKeyRange`); an empty list is a proof of
/// non-membership.
pub fn verify_key_range(
    root: &IndexRoot,
    lo: &str,
    hi: &str,
    proof: &KeyRangeProof,
) -> Result<Vec<String>, KeyRangeError> {
    let bad = |m: &str| Err(KeyRangeError(m.into()));
    if lo > hi || proof.lo != lo || proof.hi != hi {
        return bad("proof is for a different range");
    }
    let mut ids = Vec::with_capacity(proof.matches.len());
    for (i, m) in proof.matches.iter().enumerate() {
        if Some(m.index) != proof.first.checked_add(i as u64)
            || m.key.as_str() < lo
            || m.key.as_str() > hi
        {
            return Err(KeyRangeError(format!(
                "match {i} is out of place or out of range"
            )));
        }
        if i > 0 {
            let prev = &proof.matches[i - 1];
            if (prev.key.as_str(), prev.record_id.as_str())
                >= (m.key.as_str(), m.record_id.as_str())
            {
                return bad("matches are not strictly ordered");
            }
        }
        verify_leaf(root, m)?;
        ids.push(m.record_id.clone());
    }
    if proof.first == 0 {
        if proof.left.is_some() {
            return bad("left neighbour at tree edge");
        }
    } else {
        match &proof.left {
            Some(l) if l.index == proof.first - 1 && l.key.as_str() < lo => verify_leaf(root, l)?,
            _ => return bad("left neighbour missing or inside range"),
        }
    }
    let end = proof.first.wrapping_add(proof.matches.len() as u64);
    if end > root.size {
        return bad("range runs past the tree");
    }
    if end == root.size {
        if proof.right.is_some() {
            return bad("right neighbour at tree edge");
        }
    } else {
        match &proof.right {
            Some(r) if r.index == end && r.key.as_str() > hi => verify_leaf(root, r)?,
            _ => return bad("right neighbour missing or inside range"),
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod key_range_tests {
    use super::*;

    /// A sorted Merkle index over `leaves` and a proof of `[lo, hi]`, as Go's
    /// `ProveRange` builds it.
    fn prove(leaves: &[(&str, &str)], lo: &str, hi: &str) -> (IndexRoot, KeyRangeProof) {
        let mut sorted: Vec<(String, String)> = leaves
            .iter()
            .map(|(k, r)| (k.to_string(), r.to_string()))
            .collect();
        sorted.sort();
        let hashes: Vec<[u8; 32]> = sorted.iter().map(|(k, r)| sorted_leaf_hash(k, r)).collect();
        let path = |m: usize| -> Vec<String> {
            fn audit(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
                if leaves.len() <= 1 {
                    return Vec::new();
                }
                let mut k = 1;
                while k << 1 < leaves.len() {
                    k <<= 1;
                }
                if m < k {
                    let mut p = audit(m, &leaves[..k]);
                    p.push(sorted_merkle_root(&leaves[k..]));
                    p
                } else {
                    let mut p = audit(m - k, &leaves[k..]);
                    p.push(sorted_merkle_root(&leaves[..k]));
                    p
                }
            }
            audit(m, &hashes).iter().map(hex::encode).collect()
        };
        let leaf = |i: usize| LeafProof {
            key: sorted[i].0.clone(),
            record_id: sorted[i].1.clone(),
            index: i as u64,
            path: path(i),
        };
        let first = sorted
            .iter()
            .position(|(k, _)| k.as_str() >= lo)
            .unwrap_or(sorted.len());
        let end = sorted
            .iter()
            .position(|(k, _)| k.as_str() > hi)
            .unwrap_or(sorted.len());
        let root = IndexRoot {
            index: "subject_id".into(),
            size: sorted.len() as u64,
            root: hex::encode(sorted_merkle_root(&hashes)),
        };
        (
            root,
            KeyRangeProof {
                lo: lo.into(),
                hi: hi.into(),
                first: first as u64,
                matches: (first..end).map(leaf).collect(),
                left: (first > 0).then(|| leaf(first - 1)),
                right: (end < sorted.len()).then(|| leaf(end)),
            },
        )
    }

    #[test]
    fn proves_members_and_non_members() {
        let leaves = [("a", "1"), ("b", "2"), ("b", "3"), ("c", "4"), ("e", "5")];
        let (root, proof) = prove(&leaves, "b", "b");
        assert_eq!(
            verify_key_range(&root, "b", "b", &proof).unwrap(),
            vec!["2", "3"]
        );
        let (root, proof) = prove(&leaves, "d", "d");
        assert!(
            verify_key_range(&root, "d", "d", &proof)
                .unwrap()
                .is_empty(),
            "a non-member between leaves"
        );
        let (root, proof) = prove(&leaves, "0", "0");
        assert!(
            verify_key_range(&root, "0", "0", &proof)
                .unwrap()
                .is_empty(),
            "before the first leaf"
        );
        let (root, proof) = prove(&leaves, "z", "z");
        assert!(
            verify_key_range(&root, "z", "z", &proof)
                .unwrap()
                .is_empty(),
            "after the last leaf"
        );
        let (root, proof) = prove(&[], "a", "a");
        assert!(
            verify_key_range(&root, "a", "a", &proof)
                .unwrap()
                .is_empty(),
            "an empty index"
        );
    }

    #[test]
    fn refuses_a_hidden_or_moved_leaf() {
        let leaves = [("a", "1"), ("b", "2"), ("b", "3"), ("c", "4")];
        let (root, proof) = prove(&leaves, "b", "b");
        let mut dropped = proof.clone();
        dropped.matches.pop();
        assert!(
            verify_key_range(&root, "b", "b", &dropped).is_err(),
            "a match left out"
        );
        let mut no_left = proof.clone();
        no_left.left = None;
        assert!(verify_key_range(&root, "b", "b", &no_left).is_err());
        let mut no_right = proof.clone();
        no_right.right = None;
        assert!(verify_key_range(&root, "b", "b", &no_right).is_err());
        assert!(
            verify_key_range(&root, "a", "b", &proof).is_err(),
            "another range"
        );
        let mut swapped = proof.clone();
        swapped.matches.swap(0, 1);
        assert!(verify_key_range(&root, "b", "b", &swapped).is_err());
        let mut forged = proof;
        forged.matches[0].record_id = "9".into();
        assert!(verify_key_range(&root, "b", "b", &forged).is_err());
        assert!(verify_key_range(
            &root,
            "c",
            "b",
            &KeyRangeProof {
                lo: "c".into(),
                hi: "b".into(),
                ..Default::default()
            }
        )
        .is_err());
    }
}
