//! `capsule-emit-store` -- evidence semantics over an embedded commitment history.
//!
//! This crate implements the store-level semantics of the Evidence Layer
//! Internet-Draft, `draft-mih-agent-evidence-layer-00` ("the I-D"; source:
//! <https://github.com/action-state-group/agent-action-capsule/blob/main/spec/draft-mih-agent-evidence-layer-00.md>).
//! Each public item names the I-D section it implements. The I-D is
//! implementation-independent: a store conforms by meeting its requirements,
//! not by using this crate.
//!
//! Two layers, kept distinct:
//!
//! ```text
//! evidencebook   records · epistemic types · links · retention · disclosure
//!                index classes · request answers · reconcile/close
//!   embeds
//! cll            append order · MMR · checkpoint · inclusion · consistency
//! ```
//!
//! The Checkpointed Local Log (`cll`, published as `checkpointed-local-log`)
//! is the reference commitment substrate. It is embedded, never exposed: no
//! public item of this crate takes or returns a `cll` type
//! (`tests/public_api.rs` enforces this), except the CLL backend a shelf's
//! host log hands its host, whose own log layer runs on it. Callers ask the book's substrate for
//! checkpoints and inclusion evidence in this crate's own types.
//!
//! Answers, reconcile inputs and index rebuilds read a book through the
//! read-only [`store`] traits, which the substrate implements. A caller whose
//! own checkpointer owns the log files implements them over its own index
//! instead, and this crate never opens those files.
//!
//! The crate carries no deployment vocabulary. Record kinds, correlation key
//! names and content comparators belong to the calling profile and are
//! supplied by it.
//!
//! | I-D section | Module |
//! |---|---|
//! | Record header (anchor `record`); Epistemic Type; Typed Links | [`record`]; sealing a record as Go's book does, [`seal`] |
//! | Record/Payload Separation; Retention States | [`retention`] |
//! | Disclosure Records | [`disclosure`] |
//! | Index Classes | [`index`] |
//! | The Commitment-Substrate Interface | [`substrate`]; the read-only store an answer reads, [`store`] |
//! | Answering a Request; Three Kinds of "No" | [`request`] |
//! | Answering a Request: the artifact response | [`answer`]; the requests a book was asked, [`received`]; definition-digest derivations, [`derivation`]; the served-summary derivation, [`served_summary`] |
//! | Answering a Request: the responder (gate, decision, the record of having answered) and the requester (the record of having asked, recorded absence) | [`respond`], [`ask`] |
//! | Reconcile and Close | [`reconcile`] |
//! | (the subject convention v0, evidencebook#116: `subject_root`, `subject_close`, membership, the subject bundle's verifier) | [`subject`] |
//! | Privacy Considerations: What a Checkpoint Reveals | [`padding`] |
//! | (record identity: JCS and JSON-DIGEST) | [`canonical`] |
//!
//! The x-deal-v0 and x-deal-v1 deal record profiles are not Evidence Layer
//! semantics and are not in this crate: they live outside this crate
//! (evidencebook#1282), built on this one.
//!
//! The cargo feature `shelf` adds [`shelf`] (evidencebook#254): one subject
//! key's books in one SQLite file, the same file the Go and Python shelves write, with books that write, host logs, the writer lock and the
//! heartbeat cadence. Without the feature none of its dependencies is
//! built.

pub mod answer;
pub mod ask;
pub mod bundle;
pub mod canonical;
pub mod card_registration;
pub mod derivation;
pub mod derived;
pub mod disclosure;
mod ed25519;
mod gojson;
mod gojson_fold;
pub mod index;
pub mod padding;
pub mod policy_check;
pub mod received;
pub mod reconcile;
pub mod record;
pub mod request;
pub mod respond;
pub mod retention;
pub mod seal;
pub mod served_summary;
#[cfg(feature = "shelf")]
pub mod shelf;
pub mod shelf_facts;
pub mod standard_history;
pub mod staple;
pub mod store;
pub mod subject;
pub mod subject_bundle;
pub mod substrate;
pub mod time_marker;
