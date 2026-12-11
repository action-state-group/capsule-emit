//! The disclosure pack profile v0 refusal check (evidencebook
//! `docs/disclosure-pack-profile-v0.md` §6 and §8): whether a signed refusal
//! agrees with the policy its responder committed to when the request was
//! made. A port of the Go store's `PolicyCheck` and `ParseDisclosurePack`,
//! run on the same vectors (`go/store/testdata/disclosure-pack`).
//!
//! The check is a pure function of [`PolicyCheckInput`]: it reads no book and
//! no clock. It does not change what any responder answers.
//!
//! It reads the request and the retained member strictly. Go reads both
//! leniently: it merges a repeated name, matches a name in another case,
//! replaces invalid text and reads past a number with no canonical form. On
//! such input, which no honest requester or holder writes, this check says
//! [`PolicyStatus::NotChecked`], so it differs from Go's only by raising no
//! finding.

use crate::answer::{DERIVATION_HISTORY_CARD, DERIVATION_HISTORY_CARD_2};
use crate::canonical::jcs;
use crate::derivation::decode_strict_to;
use crate::gojson::name_matches;
use crate::respond::PROFILE_V1;
use evidence_request::registry::Reason;
use evidence_request::request::{parse_json, Coverage, Derivation, Subject};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// The profile token of a disclosure-pack/0 member.
pub const PACK_PROFILE: &str = "disclosure-pack/0";
/// The private-class baseline a member names.
pub const PACK_BASELINE: &str = "disclosure-baseline@1";

/// The classes of `disclosure-baseline@1`, which every member lists.
const BASELINE_PRIVATE: [&str; 7] = [
    "amounts",
    "counterparty_identities",
    "exact_timestamps",
    "free_text",
    "other_customers",
    "payload_content",
    "reasoning",
];

/// What a stranger's tier may list.
const STRANGER_ANSWERS: [&str; 4] = [
    "checkpoints",
    "checkpoint_range",
    "history_card/1",
    "history_card/2",
];
/// What the identified tier may list besides a derivation's digest.
const IDENTIFIED_ANSWERS: [&str; 5] = [
    "checkpoints",
    "checkpoint_range",
    "history_card/1",
    "history_card/2",
    "standard_history/5",
];
/// What the counterparty tier may list besides a derivation's digest.
const COUNTERPARTY_ANSWERS: [&str; 10] = [
    "checkpoints",
    "checkpoint_range",
    "history_card/1",
    "history_card/2",
    "standard_history/5",
    "record",
    "exchange", // vocabulary-gate: request-draft wire token
    "correlation",
    "deal_half",
    "adjudication",
];
const UNDER_CONTRACT_ANSWERS: [&str; 2] = ["range", "full_history"];

/// The largest integer JSON carries exactly (2^53 - 1).
const MAX_SAFE: i64 = crate::canonical::MAX_SAFE_INTEGER;

/// The most objects and arrays Go's JCS (AAC's `canonical.JCS`) nests.
const MAX_LEVELS: usize = 128;

/// The Mesh plugin's request cap, which an earlier member is checked under.
const EARLIER_MAX_REQUEST_BYTES: i64 = 16 << 10;

/// Why a disclosure pack member was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid: disclosure pack: {0}")]
pub struct PackError(pub String);

fn bad<T>(why: impl Into<String>) -> Result<T, PackError> {
    Err(PackError(why.into()))
}

/// A `disclosure-pack/0` `policy` member.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DisclosurePack {
    pub profile: String,
    pub baseline: String,
    pub private: Vec<String>,
    pub tiers: PackTiers,
    pub judged: Vec<JudgedRow>,
    pub max_request_bytes: i64,
    /// Holder settings that are not disclosure; the profile does not
    /// interpret them, but the policy digest covers them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
}

/// The four tiers of a member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackTiers {
    pub stranger: PackTier,
    pub identified: PackTier,
    pub counterparty: PackTier,
    pub under_contract: PackTier,
}

/// What one tier is answered, beside what the tiers below it list, and its
/// budget. Only an empty `under_contract` may have no budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackTier {
    pub answers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<PackBudget>,
}

/// At most `asks` requests in any `per`; no `asks` sets no limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackBudget {
    pub asks: Option<i64>,
    pub per: String,
    pub placeholder: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
}

/// A judged row of a published pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JudgedRow {
    pub id: String,
    pub pack: String,
    pub version: String,
    pub digest: String,
}

impl DisclosurePack {
    /// Reads a `disclosure-pack/0` member. It refuses what the profile's
    /// schema (`schemas/disclosure-pack.schema.json`) refuses, a member name
    /// repeated at any depth, a number written with a fraction or exponent,
    /// and a member with no JCS form. It does not apply the refusals a signer
    /// adds (a nonempty `judged` or `under_contract`, an unheld derivation).
    pub fn parse(member: &[u8]) -> Result<DisclosurePack, PackError> {
        // The whole member has a JCS form, settings included (profile §1).
        let value = decode_strict_to(member, MAX_LEVELS).map_err(|e| PackError(e.to_string()))?;
        let pack = read_pack(&value)?;
        pack.digest()?;
        Ok(pack)
    }

    /// Refuses a member the profile's schema refuses.
    pub fn validate(&self) -> Result<(), PackError> {
        let body = serde_json::to_vec(self).map_err(|e| PackError(e.to_string()))?;
        DisclosurePack::parse(&body).map(|_| ())
    }

    /// The policy digest: the SHA-256 of the member's JCS octets.
    pub fn digest(&self) -> Result<String, PackError> {
        let value = serde_json::to_value(self).map_err(|e| PackError(e.to_string()))?;
        let Some(body) = canonical(&value) else {
            return bad("the member has no JCS form");
        };
        Ok(hex::encode(Sha256::digest(&body)))
    }

    /// Whether `tier`, or a tier below it, lists `token`.
    fn answers(&self, tier: Tier, token: &str) -> bool {
        let tiers = &self.tiers;
        [
            (Tier::Stranger, &tiers.stranger),
            (Tier::Identified, &tiers.identified),
            (Tier::Counterparty, &tiers.counterparty),
        ]
        .iter()
        .filter(|(t, _)| *t <= tier)
        .any(|(_, listed)| listed.answers.iter().any(|a| a == token))
    }

    fn budget(&self, tier: Tier) -> Option<&PackBudget> {
        match tier {
            Tier::Stranger => self.tiers.stranger.budget.as_ref(),
            Tier::Identified => self.tiers.identified.budget.as_ref(),
            Tier::Counterparty => self.tiers.counterparty.budget.as_ref(),
        }
    }
}

/// The JCS octets Go would write for `value`: `None` for a number with no
/// canonical form or nesting past [`MAX_LEVELS`].
fn canonical(value: &Value) -> Option<Vec<u8>> {
    fn within(value: &Value, levels: usize) -> bool {
        let inside = |v: &Value| within(v, levels - 1);
        match value {
            Value::Array(items) => levels > 0 && items.iter().all(inside),
            Value::Object(members) => levels > 0 && members.values().all(inside),
            _ => true,
        }
    }
    within(value, MAX_LEVELS).then(|| jcs(value).ok()).flatten()
}

/// The members of the object `value`, which has every name of `required`
/// and none outside `required` and `optional`.
fn closed<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
    what: &str,
) -> Result<&'a Map<String, Value>, PackError> {
    let Some(object) = value.as_object() else {
        return bad(format!("{what} is not an object"));
    };
    if let Some(name) = object
        .keys()
        .find(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return bad(format!("{what} has an unknown member {name:?}"));
    }
    if let Some(name) = required.iter().find(|r| !object.contains_key(**r)) {
        return bad(format!("{what} has no {name}"));
    }
    Ok(object)
}

fn text(value: &Value, what: &str) -> Result<String, PackError> {
    match value.as_str() {
        Some(s) => Ok(s.to_string()),
        None => bad(format!("{what} is not a string")),
    }
}

fn array<'a>(value: &'a Value, what: &str) -> Result<&'a Vec<Value>, PackError> {
    match value.as_array() {
        Some(a) => Ok(a),
        None => bad(format!("{what} is not an array")),
    }
}

/// An integer from `min` to 2^53 - 1, written with no fraction or exponent.
fn integer(value: &Value, min: i64, what: &str) -> Result<i64, PackError> {
    match value.as_i64() {
        Some(n) if (min..=MAX_SAFE).contains(&n) => Ok(n),
        _ => bad(format!("{what} is not an integer from {min} to {MAX_SAFE}")),
    }
}

/// A list of distinct strings, each of which `allowed` accepts.
fn distinct(
    value: &Value,
    allowed: impl Fn(&str) -> bool,
    what: &str,
) -> Result<Vec<String>, PackError> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for item in array(value, what)? {
        let item = text(item, what)?;
        if !allowed(&item) {
            return bad(format!("{what} may not list {item:?}"));
        }
        if !seen.insert(item.clone()) {
            return bad(format!("{what} lists {item:?} twice"));
        }
        out.push(item);
    }
    Ok(out)
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_class(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// The schema's `per`: `PnD`, `PnDTnHnMnS` or `PTnHnMnS`, with the time parts
/// in that order, at least one nonzero digit.
fn is_period(s: &str) -> bool {
    fn part(rest: &str, unit: char) -> Option<&str> {
        let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        (after.len() < rest.len())
            .then(|| after.strip_prefix(unit))
            .flatten()
    }
    let Some(mut rest) = s.strip_prefix('P') else {
        return false;
    };
    let days = part(rest, 'D');
    rest = days.unwrap_or(rest);
    if let Some(mut time) = rest.strip_prefix('T') {
        let mut parts = 0;
        for unit in ['H', 'M', 'S'] {
            if let Some(after) = part(time, unit) {
                time = after;
                parts += 1;
            }
        }
        if parts == 0 {
            return false;
        }
        rest = time;
    } else if days.is_none() {
        return false;
    }
    rest.is_empty() && s.bytes().any(|c| matches!(c, b'1'..=b'9'))
}

/// A budget; `stranger` is the strangers', which may be shared and, with a
/// finite `asks`, must be.
fn read_budget(value: &Value, stranger: bool, what: &str) -> Result<PackBudget, PackError> {
    let optional: &[&str] = if stranger { &["shared"] } else { &[] };
    let object = closed(value, &["asks", "per", "placeholder"], optional, what)?;
    let asks = match &object["asks"] {
        Value::Null => None,
        n => Some(integer(n, 0, what)?),
    };
    let per = text(&object["per"], what)?;
    if !is_period(&per) {
        return bad(format!("{what}: per {per:?} is not a period"));
    }
    if object["placeholder"] != Value::Bool(true) {
        return bad(format!("{what}: placeholder is not true"));
    }
    let shared = match object.get("shared") {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return bad(format!("{what}: shared is not true")),
    };
    if stranger && asks.is_some() && !shared {
        return bad(format!("{what}: a finite stranger budget is shared"));
    }
    Ok(PackBudget {
        asks,
        per,
        placeholder: true,
        shared,
    })
}

fn read_tier(value: &Value, tier: &str) -> Result<PackTier, PackError> {
    let contract = tier == "under_contract";
    let (required, optional): (&[&str], &[&str]) = if contract {
        (&["answers"], &["budget"])
    } else {
        (&["answers", "budget"], &[])
    };
    let object = closed(value, required, optional, tier)?;
    let answers = distinct(
        &object["answers"],
        |a| match tier {
            "stranger" => STRANGER_ANSWERS.contains(&a),
            "identified" => IDENTIFIED_ANSWERS.contains(&a) || is_digest(a),
            "counterparty" => COUNTERPARTY_ANSWERS.contains(&a) || is_digest(a),
            _ => UNDER_CONTRACT_ANSWERS.contains(&a),
        },
        tier,
    )?;
    let budget = object
        .get("budget")
        .map(|b| read_budget(b, tier == "stranger", tier))
        .transpose()?;
    if !answers.is_empty() && budget.is_none() {
        return bad(format!("{tier} answers and has no budget"));
    }
    Ok(PackTier { answers, budget })
}

fn read_judged(value: &Value) -> Result<JudgedRow, PackError> {
    let object = closed(value, &["id", "pack", "version", "digest"], &[], "judged")?;
    let named = |name: &str| -> Result<String, PackError> {
        let s = text(&object[name], name)?;
        if s.is_empty() {
            return bad(format!("a judged row's {name} is empty"));
        }
        Ok(s)
    };
    let row = JudgedRow {
        id: named("id")?,
        pack: named("pack")?,
        version: named("version")?,
        digest: named("digest")?,
    };
    if !is_digest(&row.digest) {
        return bad("a judged row's digest is not a digest");
    }
    Ok(row)
}

fn read_pack(value: &Value) -> Result<DisclosurePack, PackError> {
    let object = closed(
        value,
        &[
            "profile",
            "baseline",
            "private",
            "tiers",
            "judged",
            "max_request_bytes",
        ],
        &["settings"],
        "the member",
    )?;
    let constant = |name: &str, want: &str| -> Result<String, PackError> {
        match object[name].as_str() {
            Some(s) if s == want => Ok(s.to_string()),
            _ => bad(format!("{name} is not {want}")),
        }
    };
    let private = distinct(&object["private"], is_class, "private")?;
    if let Some(class) = BASELINE_PRIVATE
        .iter()
        .find(|c| !private.iter().any(|p| p == *c))
    {
        return bad(format!("private leaves out {class}"));
    }
    let tiers = closed(
        &object["tiers"],
        &["stranger", "identified", "counterparty", "under_contract"],
        &[],
        "tiers",
    )?;
    let settings = match object.get("settings") {
        None => None,
        Some(v @ Value::Object(_)) => Some(v.clone()),
        Some(_) => return bad("settings is not an object"),
    };
    Ok(DisclosurePack {
        profile: constant("profile", PACK_PROFILE)?,
        baseline: constant("baseline", PACK_BASELINE)?,
        private,
        tiers: PackTiers {
            stranger: read_tier(&tiers["stranger"], "stranger")?,
            identified: read_tier(&tiers["identified"], "identified")?,
            counterparty: read_tier(&tiers["counterparty"], "counterparty")?,
            under_contract: read_tier(&tiers["under_contract"], "under_contract")?,
        },
        judged: array(&object["judged"], "judged")?
            .iter()
            .map(read_judged)
            .collect::<Result<_, _>>()?,
        max_request_bytes: integer(&object["max_request_bytes"], 1, "max_request_bytes")?,
        settings,
    })
}

/// The result of a refusal check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyStatus {
    Match,
    Mismatch,
    NotChecked,
}

/// The finding a [`PolicyStatus::Mismatch`] raises.
pub const FINDING_POLICY_MISMATCH: &str = "policy_mismatch";

/// What an asker's sealed `evidence_request` keeps of the commitment it held
/// when it asked. A later fetch never changes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedPolicy {
    /// The file digest the commitment pins (`lcap.policy_digest`).
    pub policy_digest: String,
    /// The subject forms the commitment says it answers.
    pub subjects: Vec<String>,
    /// The file's `policy` member, as JSON text.
    pub policy: Vec<u8>,
    /// The log of the checkpoint carried by the commitment the asker
    /// fetched for this ask, never by an older cached one. Empty when not
    /// kept.
    pub log_id: String,
}

/// What the asker holds itself. A tier is never taken from a label.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyEvidence {
    /// The asker signed the request it sealed.
    pub authenticated: bool,
    /// The records an exchange or correlation subject names, as the asker's
    /// own evidence shows them. A record subject names its own digest,
    /// whatever is listed here.
    pub subject_records: Vec<String>,
    /// The records the asker holds a counterparty half of.
    pub records: Vec<PolicyRecordProof>,
    /// The checkpoints the asker held when it asked. A `policy_declined` is
    /// read as policy only with the one the request pins.
    pub checkpoints: Vec<PolicyCheckpointProof>,
}

/// What the asker can show about the log that answered, beside its
/// [`PolicyEvidence`]: what [`policy_check_with_log`] needs to hold a
/// `policy_declined` of a counterparty-only answer against the responder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyLogEvidence {
    /// The records the asker verified, by an inclusion proof, to be in the log
    /// of one of the evidence's checkpoints.
    pub included: Vec<PolicyInclusion>,
    /// The carriage that took this request to the responder authenticated it
    /// as the asker those records name. `PolicyEvidence::authenticated` does
    /// not say so: a request the asker signed can still be sent
    /// unauthenticated, and is then answered as a stranger's. Set it only when
    /// the transport did authenticate the asker. A mismatch that depends on a
    /// signed tier (the pack does not answer the ask to a stranger) needs it,
    /// whatever the refusal reason but `derivation_unsupported`, and rests on
    /// the asker's own statement, which no third party can check.
    pub carriage_authenticated: bool,
}

/// `record` is in the log of `checkpoint`, one of the evidence's checkpoints.
/// Fill it only from an inclusion proof that verified under that checkpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyInclusion {
    pub record: String,
    pub checkpoint: String,
}

/// A checkpoint, named by the digest a request pins, of the log `log_id` and
/// signed by `signed_by`. Only one signed by `responder` proves anything.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyCheckpointProof {
    pub checkpoint: String,
    pub signed_by: String,
    pub log_id: String,
}

/// A record signed by `signed_by` that names `counterparty` as its
/// counterparty; each is `asker`, `responder` or another party. Only a record
/// signed by the responder naming the asker proves anything.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRecordProof {
    pub record: String,
    pub signed_by: String,
    pub counterparty: String,
}

/// One refusal to check against the policy in force when the request was
/// made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyCheckInput {
    /// `None` when no commitment was held.
    pub retained: Option<RetainedPolicy>,
    /// The evidence request as sent, in JSON.
    pub request: Vec<u8>,
    /// The refusal's reason token.
    pub reason: String,
    pub evidence: PolicyEvidence,
    /// The derivation definition digests the checker can resolve.
    pub known_definitions: Vec<String>,
    /// Names the request in the finding.
    pub request_digest: String,
    /// Names the refusal in the finding.
    pub refusal_digest: String,
}

/// The `policy_mismatch` finding: what an asker does with it is its admission
/// pack's to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMismatchFinding {
    pub finding: String,
    pub policy_digest: String,
    pub request_digest: String,
    pub refusal_digest: String,
}

/// A status and why; `finding` is set for a mismatch only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyCheckResult {
    pub status: PolicyStatus,
    pub why: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<PolicyMismatchFinding>,
}

fn result(status: PolicyStatus, why: impl Into<String>) -> PolicyCheckResult {
    PolicyCheckResult {
        status,
        why: why.into(),
        finding: None,
    }
}

fn matches(why: impl Into<String>) -> PolicyCheckResult {
    result(PolicyStatus::Match, why)
}

fn not_checked(why: impl Into<String>) -> PolicyCheckResult {
    result(PolicyStatus::NotChecked, why)
}

fn mismatch(input: &PolicyCheckInput, retained: &RetainedPolicy, why: &str) -> PolicyCheckResult {
    PolicyCheckResult {
        finding: Some(PolicyMismatchFinding {
            finding: FINDING_POLICY_MISMATCH.into(),
            policy_digest: retained.policy_digest.clone(),
            request_digest: input.request_digest.clone(),
            refusal_digest: input.refusal_digest.clone(),
        }),
        ..result(PolicyStatus::Mismatch, why)
    }
}

/// A requester's tier, lowest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    Stranger,
    Identified,
    Counterparty,
}

struct CheckedRequest {
    subject: String,
    derivation: String,
    /// The digest a record subject names.
    record: String,
    v1: bool,
    size: usize,
}

fn record_subject(subject: &str) -> bool {
    matches!(
        subject,
        "record" | "exchange" | "correlation" // vocabulary-gate: request-draft wire token
    )
}

/// Checks a signed refusal against the retained policy (profile §6, §8), with
/// nothing shown about the log that answered. See [`policy_check_with_log`].
pub fn policy_check(input: &PolicyCheckInput) -> PolicyCheckResult {
    policy_check_with_log(input, &PolicyLogEvidence::default())
}

/// [`policy_check`] with what the asker can show about the log that answered.
pub fn policy_check_with_log(
    input: &PolicyCheckInput,
    log: &PolicyLogEvidence,
) -> PolicyCheckResult {
    let Some(retained) = &input.retained else {
        return not_checked("no commitment was held when the request was made");
    };
    let Some(request) = read_request(&input.request) else {
        return not_checked("the request names no subject form");
    };
    let Some(member) = Member::read(&retained.policy) else {
        return not_checked("the retained policy member cannot be read");
    };
    let mut pack = None;
    let mut limit = EARLIER_MAX_REQUEST_BYTES;
    if !member.profile.is_empty() {
        match DisclosurePack::parse(&retained.policy) {
            Ok(p) => {
                limit = p.max_request_bytes;
                pack = Some(p);
            }
            Err(e) => {
                return not_checked(format!("the retained policy member cannot be read: {e}"))
            }
        }
    }
    let v1 = request.v1 && i64::try_from(request.size).is_ok_and(|size| size <= limit);
    let reason = input.reason.as_str();
    let ambiguous =
        reason == Reason::PolicyDeclined.token() || reason == Reason::NotAuthorized.token();
    if reason == Reason::CapacityExceeded.token() {
        return not_checked(
            "the responder states a limit of its own, which no policy promises past",
        );
    }
    if ambiguous && !v1 {
        return not_checked(
            "an honest responder also sends this reason for limits no policy promises past",
        );
    }
    if !ambiguous
        && reason != Reason::DerivationUnsupported.token()
        && reason != Reason::NoSuchSubject.token()
    {
        return matches("the refusal blames the request");
    }
    if !retained.subjects.contains(&request.subject) {
        return matches("the commitment does not answer this subject form");
    }
    let checked = match &pack {
        None => check_earlier(input, retained, &member, &request, ambiguous),
        Some(pack) => check_pack(pack, input, retained, &request),
    };
    if checked.status == PolicyStatus::Mismatch
        && !request.derivation.is_empty()
        && !derivation_applies(&request.derivation, &request.subject)
    {
        return matches(
            "no policy promises this derivation over this subject, so the refusal withholds nothing",
        );
    }
    match &pack {
        Some(pack) if checked.status == PolicyStatus::Mismatch => {
            signed_tier_verdict(pack, input, retained, &request, log, checked)
        }
        _ => checked,
    }
}

/// Holds a MISMATCH that depends on the asker's signed tier to the evidence
/// that tier needs. A request the asker signed can still reach the responder
/// unauthenticated, and is then answered as a stranger's, so a refusal of what
/// only a signed tier is answered is an honest one unless the carriage
/// authenticated the request (`carriage_authenticated`). A responder refuses
/// `derivation_unsupported` from registration alone, before it reads any tier,
/// so that reason depends on none.
///
/// A counterparty-only answer refused with `policy_declined` or
/// `not_authorized` also needs a record naming the asker in the log that
/// answered: a windowed responder knows an asker from the records of one
/// window's log, and a log that did not name it refuses honestly. A refusal
/// carries no log id, so the check takes it to come from the book of the
/// retained commitment's log.
fn signed_tier_verdict(
    pack: &DisclosurePack,
    input: &PolicyCheckInput,
    retained: &RetainedPolicy,
    request: &CheckedRequest,
    log: &PolicyLogEvidence,
    mut checked: PolicyCheckResult,
) -> PolicyCheckResult {
    let token = if request.derivation.is_empty() {
        request.subject.as_str()
    } else {
        request.derivation.as_str()
    };
    if !input.evidence.authenticated
        || input.reason == Reason::DerivationUnsupported.token()
        || pack.answers(Tier::Stranger, token)
    {
        return checked;
    }
    let refused_by_tier = input.reason == Reason::PolicyDeclined.token()
        || input.reason == Reason::NotAuthorized.token();
    if refused_by_tier
        && !pack.answers(Tier::Identified, token)
        && !record_in_answering_log(retained, &input.evidence, log)
    {
        return not_checked(
            "only a counterparty is answered this, and the asker did not show a record naming it in the log that answered",
        );
    }
    if !log.carriage_authenticated {
        return not_checked(
            "the answer depends on who asked, and the asker did not show that the request reached the responder authenticated as it",
        );
    }
    checked.why.push_str(
        "; this rests on the asker's own statement that its carriage authenticated the request",
    );
    checked
}

/// The digest of the one published `exchange_corroboration/1` definition
/// document.
const EXCHANGE_CORROBORATION_DEFINITION: &str =
    "c545ac977a0bb17f297a5fb4857909d3d81aa63ea7127ab149caa00e470feeb8";

/// Whether `derivation` is answered over `subject` at all. A member lists only
/// registered tokens and two kinds of definition digest (profile §3), so a
/// digest other than `exchange_corroboration/1`'s is a Service History.
fn derivation_applies(derivation: &str, subject: &str) -> bool {
    if derivation == DERIVATION_HISTORY_CARD || derivation == DERIVATION_HISTORY_CARD_2 {
        // ER -03 §8.1.
        matches!(subject, "full_history" | "checkpoints")
    } else if derivation.starts_with("standard_history/") {
        subject == "full_history"
    } else if derivation == EXCHANGE_CORROBORATION_DEFINITION {
        subject == "correlation" // vocabulary-gate: request-draft wire token
    } else {
        is_digest(derivation) && subject == "full_history"
    }
}

/// The object `text` holds, read strictly ([`decode_strict_to`]), with no
/// name of `names` written in another case; `None` otherwise. A `null` reads
/// as an object with no members.
fn read_object(text: &[u8], names: &[&str]) -> Option<Map<String, Value>> {
    let object = match decode_strict_to(text, MAX_LEVELS).ok()? {
        Value::Null => Map::new(),
        Value::Object(o) => o,
        _ => return None,
    };
    let other_case = |key: &String| {
        names
            .iter()
            .any(|name| key != name && name_matches(key, name))
    };
    (!object.keys().any(other_case)).then_some(object)
}

/// What the check reads of a member before it knows its shape. A key of
/// another type than expected reads as saying nothing.
struct Member {
    profile: String,
    stranger_safe: Vec<String>,
    segments: String,
}

impl Member {
    /// `None` when the member cannot be read: not read by [`read_object`], or
    /// a `profile` that is not a string.
    fn read(policy: &[u8]) -> Option<Member> {
        let object = read_object(
            policy,
            &["profile", "stranger_safe", "share_history_segments"],
        )?;
        let text = |name: &str| object.get(name).and_then(Value::as_str);
        let profile = match object.get("profile") {
            None | Some(Value::Null) => "",
            Some(v) => v.as_str()?,
        };
        let stranger_safe = object
            .get("stranger_safe")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect();
        Some(Member {
            profile: profile.to_string(),
            stranger_safe,
            segments: text("share_history_segments")
                .unwrap_or_default()
                .to_string(),
        })
    }
}

/// `None` when [`read_object`] does not read the request, or its `subject`
/// does not name one form, or `derivation`, `profile` or a record subject is
/// neither a string nor `null`.
fn read_request(raw: &[u8]) -> Option<CheckedRequest> {
    let object = read_object(raw, &["subject", "derivation", "profile"])?;
    let text = |value: Option<&Value>| match value {
        None | Some(Value::Null) => Some(String::new()),
        Some(v) => v.as_str().map(str::to_string),
    };
    let subject = object.get("subject")?.as_object()?;
    if subject.len() != 1 {
        return None;
    }
    let (kind, named) = subject.iter().next()?;
    let record = if kind == "record" {
        text(Some(named))?
    } else {
        String::new()
    };
    let derivation = text(object.get("derivation"))?;
    let v1 = text(object.get("profile"))? == PROFILE_V1;
    Some(CheckedRequest {
        subject: kind.clone(),
        derivation,
        record,
        v1,
        size: canonical(&Value::Object(object.clone()))?.len(),
    })
}

/// The `NOT_CHECKED` of a `policy_declined` that something other than policy
/// may explain.
const WHY_DECLINED_UNREAD: &str =
    "policy_declined does not say why, and the asker cannot show that only policy explains it";

/// The Mesh plugin's check of a member without a profile: only what
/// `stranger_safe` lists is held against the responder, and a
/// `policy_declined` of it only as [`only_policy_declines`] reads one.
fn check_earlier(
    input: &PolicyCheckInput,
    retained: &RetainedPolicy,
    member: &Member,
    request: &CheckedRequest,
    ambiguous: bool,
) -> PolicyCheckResult {
    let subject = request.subject.as_str();
    let derivation = request.derivation.as_str();
    let asked = match (derivation, subject) {
        ("", "checkpoints" | "checkpoint_range") => subject,
        ("", _) => "",
        (_, "full_history" | "checkpoints") => derivation,
        _ => "",
    };
    if !asked.is_empty() && member.stranger_safe.iter().any(|s| s == asked) {
        if input.reason == Reason::PolicyDeclined.token()
            && !only_policy_declines(retained, &input.request, &input.evidence)
        {
            return not_checked(WHY_DECLINED_UNREAD);
        }
        return mismatch(
            input,
            retained,
            "the policy answers this to any asker, and the refusal withholds it by policy",
        );
    }
    if ambiguous
        && derivation.is_empty()
        && (matches!(subject, "range" | "full_history")
            || (record_subject(subject) && member.segments == "off"))
    {
        return matches("the policy answers record bodies of this subject to no one");
    }
    not_checked("whether this is answered depends on who asks")
}

fn check_pack(
    pack: &DisclosurePack,
    input: &PolicyCheckInput,
    retained: &RetainedPolicy,
    request: &CheckedRequest,
) -> PolicyCheckResult {
    let subject = request.subject.as_str();
    let token = if request.derivation.is_empty() {
        subject
    } else {
        request.derivation.as_str()
    };
    if is_digest(token) && !input.known_definitions.iter().any(|d| d == token) {
        return not_checked("the derivation's definition document is not held");
    }
    let (tier, proven) = proven_tier(&input.evidence, request);
    // A record the asker cannot show the responder holds may not exist.
    if input.reason == Reason::NoSuchSubject.token() && record_subject(subject) && !proven {
        return not_checked("no record the responder signed shows it holds this subject");
    }
    if matches!(subject, "range" | "full_history")
        && request.derivation.is_empty()
        && pack
            .tiers
            .under_contract
            .answers
            .iter()
            .any(|a| a == subject)
    {
        return not_checked("no contract is shown to name this subject");
    }
    if !pack.answers(tier, token) {
        return matches("the policy does not answer this to the asker's tier");
    }
    if input.reason == Reason::PolicyDeclined.token() {
        // For the same reason a signed asker may have been counted in either
        // signed tier, whatever its evidence shows.
        let tiers: &[Tier] = if input.evidence.authenticated {
            &[Tier::Identified, Tier::Counterparty]
        } else {
            &[Tier::Stranger]
        };
        for &t in tiers {
            let finite = pack.budget(t).is_some_and(|b| b.asks.is_some());
            if finite && !(t == Tier::Stranger && pack.answers(t, token)) {
                return not_checked(
                    "a budget may have declined this ask, and the asker cannot know the count",
                );
            }
        }
    }
    if !pack.judged.is_empty() {
        return not_checked("a judged row may have capped this request");
    }
    if input.reason == Reason::PolicyDeclined.token()
        && !only_policy_declines(retained, &input.request, &input.evidence)
    {
        return not_checked(WHY_DECLINED_UNREAD);
    }
    // An exchange or correlation names whatever records the responder holds
    // for it, and a counterparty is answered only when every one names it. The
    // asker's own list cannot show that it is the whole set.
    let applies = request.derivation.is_empty() || derivation_applies(&request.derivation, subject);
    if applies
        && matches!(subject, "exchange" | "correlation") // vocabulary-gate: request-draft wire token
        && (input.reason == Reason::NoSuchSubject.token()
            || !pack.answers(Tier::Identified, token))
    {
        return not_checked(
            "only the asker's own list says which records the subject names, and the responder may hold one that names someone else",
        );
    }
    mismatch(
        input,
        retained,
        "the policy answers this to the asker's tier, and the refusal withholds it",
    )
}

/// Whether a record the responder signed, naming the asker, is in the log the
/// retained commitment's checkpoint is of, under a checkpoint of that log the
/// responder signed. [`only_policy_declines`] requires that log to be the one
/// the request pins, so it is the one that answered.
fn record_in_answering_log(
    retained: &RetainedPolicy,
    evidence: &PolicyEvidence,
    log: &PolicyLogEvidence,
) -> bool {
    !retained.log_id.is_empty()
        && log.included.iter().any(|shown| {
            evidence.records.iter().any(|r| {
                r.record == shown.record && r.signed_by == "responder" && r.counterparty == "asker"
            }) && evidence.checkpoints.iter().any(|c| {
                c.checkpoint == shown.checkpoint
                    && c.signed_by == "responder"
                    && c.log_id == retained.log_id
            })
        })
}

/// Whether nothing but policy explains a `policy_declined` (profile §6). The
/// reason also stands for coverage the responder cannot meet, a subject it
/// does not hold and what a derivation's definition requires. None of those
/// fits a request for checkpoints or a history card pinned to a checkpoint the
/// responder signed, of the log it answers from. The request is read as the
/// responder reads it: exact member names, and exactly one coverage member.
fn only_policy_declines(
    retained: &RetainedPolicy,
    request: &[u8],
    evidence: &PolicyEvidence,
) -> bool {
    let Ok(request) = parse_json(request) else {
        return false;
    };
    let Coverage::ExpectedPin(pin) = &request.coverage else {
        return false;
    };
    let answered_by_any_checkpoint = match (&request.derivation, &request.subject) {
        (None, Subject::Checkpoints) => true,
        (Some(Derivation::Token(token)), Subject::Checkpoints | Subject::FullHistory) => {
            token == DERIVATION_HISTORY_CARD || token == DERIVATION_HISTORY_CARD_2
        }
        _ => false,
    };
    answered_by_any_checkpoint
        && !retained.log_id.is_empty()
        && evidence.checkpoints.iter().any(|c| {
            &c.checkpoint == pin && c.signed_by == "responder" && c.log_id == retained.log_id
        })
}

/// The tier the asker's evidence shows for the request's subject, and whether
/// it shows the responder holds the records the subject names: a counterparty
/// of a record subject holds a responder-signed record naming it for every
/// record the subject names, and of any other subject for some record.
fn proven_tier(evidence: &PolicyEvidence, request: &CheckedRequest) -> (Tier, bool) {
    if !evidence.authenticated {
        return (Tier::Stranger, false);
    }
    let holds = |r: &&PolicyRecordProof| r.signed_by == "responder" && r.counterparty == "asker";
    let mut held = evidence
        .records
        .iter()
        .filter(holds)
        .map(|r| r.record.as_str());
    // A record subject names its own digest, whatever the evidence lists.
    let proven = if request.subject == "record" {
        held.any(|id| id == request.record)
    } else if record_subject(&request.subject) {
        let held: HashSet<&str> = held.collect();
        !evidence.subject_records.is_empty()
            && evidence
                .subject_records
                .iter()
                .all(|id| held.contains(id.as_str()))
    } else {
        held.next().is_some()
    };
    if proven {
        (Tier::Counterparty, true)
    } else {
        (Tier::Identified, false)
    }
}
