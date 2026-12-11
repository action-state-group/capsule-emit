//! `capsule_reference` writes the one artifact type the Agent Action Capsule
//! verifiers resolve (capsule-evidence#793).

use agent_action_capsule::verify::verify;
use capsule_emit::capsule::{
    capsule_reference, seal_local_record, ChainLink, LocalRecordHeader, CHAIN_RELATION_FOLLOWS,
    CITATION_PURPOSE_COUNTERPARTY_HALF, REFERENCE_TYPE_CAPSULE,
};
use capsule_emit::ledger::{counterparty_citation_keys, counterparty_half_key};
use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};

const DUPLICATE: &str = "reference_duplicates_chain_parent";

fn cited() -> String {
    "2".repeat(64)
}

/// A reference as the crate wrote it before capsule-evidence#793.
fn old_reference(capsule_id: &str) -> Value {
    json!({
        "type": "capsule",
        "digest_alg": "SHA-256",
        "digest": capsule_id,
        "citation_purpose": CITATION_PURPOSE_COUNTERPARTY_HALF,
    })
}

fn seal(reference: Value, chain_parent: Option<String>) -> Value {
    let header = LocalRecordHeader {
        operator: "op",
        developer: "dev",
        provider: "provider",
        model_id: "model",
    };
    let chain = chain_parent.map(|parent_capsule_id| ChainLink {
        parent_capsule_id,
        relation: CHAIN_RELATION_FOLLOWS.to_string(),
    });
    seal_local_record(
        &header,
        "example/reference/1".into(),
        Map::new(),
        Some(json!([reference])),
        chain,
        &SigningKey::from_bytes(&[9u8; 32]),
    )
    .unwrap()
}

#[test]
fn capsule_reference_writes_the_agent_action_capsule_type() {
    assert_eq!(
        capsule_reference(&cited(), CITATION_PURPOSE_COUNTERPARTY_HALF),
        json!({
            "type": "agent-action-capsule",
            "digest_alg": "SHA-256",
            "digest": cited(),
            "citation_purpose": "counterparty_half",
        })
    );
}

/// Consumers seal the public constant into members of their own.
#[test]
fn the_capsule_constant_keeps_its_value() {
    assert_eq!(REFERENCE_TYPE_CAPSULE, "capsule");
}

/// The verifier compares a reference with the chain parent only under the type
/// it resolves, so the duplicate shows that it reads the new value. Each case
/// is sealed as it stands, so no finding comes from editing a sealed record.
#[test]
fn the_verifier_resolves_the_new_type_and_not_the_old_one() {
    let new = capsule_reference(&cited(), CITATION_PURPOSE_COUNTERPARTY_HALF);

    let elsewhere = verify(&seal(new.clone(), Some("3".repeat(64))), None);
    assert!(elsewhere.ok, "{:?}", elsewhere.findings);

    let duplicate = verify(&seal(new, Some(cited())), None);
    assert!(!duplicate.ok);
    assert!(duplicate.findings.iter().any(|f| f.code == DUPLICATE));

    let old = verify(&seal(old_reference(&cited()), Some(cited())), None);
    assert!(old.ok, "{:?}", old.findings);
    assert!(!old.findings.iter().any(|f| f.code == DUPLICATE));
}

#[test]
fn a_record_written_with_the_old_type_still_verifies_and_links() {
    let record = seal(old_reference(&cited()), None);
    let result = verify(&record, None);
    assert!(result.ok, "{:?}", result.findings);
    assert_eq!(
        counterparty_citation_keys(&record),
        vec![counterparty_half_key(&cited())]
    );
}
