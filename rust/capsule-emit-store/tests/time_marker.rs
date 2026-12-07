//! `time_marker`: the Capsule member that states a record's time markers
//! (evidencebook#1330), read from the withheld bundles Go wrote
//! (`testdata/time-marker`) and sealed and verified here for headers that
//! carry the markers.

use capsule_emit_store::ask::Entry;
use capsule_emit_store::bundle::verify_bundle;
use capsule_emit_store::record::{EpistemicType, Placement, Reproduction};
use capsule_emit_store::seal::{self, Producer, DEFAULT_DEVELOPER};
use capsule_emit_store::time_marker::{TimeMarker, TIME_MARKER_MEMBER};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn key() -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(b"time marker tests").into())
}

fn header() -> capsule_emit_store::record::Header {
    seal::header(
        "case",
        1,
        "2026-09-20T09:30:00Z",
        &Entry {
            record_type: "observation".into(),
            epistemic_type: EpistemicType::ObservedEvent,
            links: Vec::new(),
            statement: Value::Null,
        },
    )
    .unwrap()
}

fn placed() -> capsule_emit_store::record::Header {
    let mut h = header();
    h.placement = Some(Placement {
        clock: "stated".into(),
        time_rung: "self_attested".into(),
        actual_commit_at: "2026-09-26T12:00:01Z".into(),
    });
    h
}

fn seal_with(h: &capsule_emit_store::record::Header, key: &SigningKey) -> seal::SealedRecord {
    seal::seal_record(
        h,
        &Producer {
            operator: "case-operator",
            developer: DEFAULT_DEVELOPER,
            signer: key,
        },
    )
    .unwrap()
}

fn member(sealed: &seal::SealedRecord) -> Option<Value> {
    let capsule: Value = serde_json::from_slice(&sealed.capsule).unwrap();
    capsule.get(TIME_MARKER_MEMBER).cloned()
}

/// Every withheld bundle Go wrote reads the same marker here.
#[test]
fn reads_the_withheld_bundles_go_wrote() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../go/store/testdata/time-marker"
    );
    let index: Value =
        serde_json::from_slice(&std::fs::read(format!("{dir}/index.json")).unwrap()).unwrap();
    let cases = index.as_object().unwrap();
    assert_eq!(cases.len(), 6);
    for (name, want) in cases {
        let data = std::fs::read(format!("{dir}/{name}.json")).unwrap();
        let verified = verify_bundle(&data).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let id = want["record_id"].as_str().unwrap();
        let peer = verified
            .records
            .iter()
            .find(|r| r.record_id == id)
            .unwrap_or_else(|| panic!("{name}: record not in the bundle"));
        assert!(peer.header.is_none(), "{name}: the header is withheld");
        assert_eq!(
            peer.time_marker,
            TimeMarker {
                known: want["known"].as_bool().unwrap(),
                placed: want["placed"].as_bool().unwrap(),
                placed_records: want["placed_records"].as_i64().unwrap(),
                reproduced: want["reproduced"].as_bool().unwrap(),
            },
            "{name}"
        );
        // An absent member is never known: the old withheld bundle proves nothing.
        assert_eq!(peer.time_marker.known, !want["member"].is_null(), "{name}");
    }
}

#[test]
fn a_marked_header_is_sealed_with_its_member_and_verifies() {
    let key = key();
    let public = key.verifying_key().to_bytes();

    let sealed = seal_with(&placed(), &key);
    assert_eq!(
        member(&sealed),
        Some(json!({"rule": 1, "placement": "stated"}))
    );
    sealed.verify(&public).unwrap();

    let mut reproduced = header();
    reproduced.reproduction = Some(Reproduction {
        clock: "caller".into(),
    });
    let sealed = seal_with(&reproduced, &key);
    assert_eq!(
        member(&sealed),
        Some(json!({"rule": 1, "reproduction": "caller"}))
    );
    sealed.verify(&public).unwrap();

    let mut close = header();
    close.record_type = "close".into();
    close.seq = 3;
    close.placed_records = Some(2);
    let sealed = seal_with(&close, &key);
    assert_eq!(
        member(&sealed),
        Some(json!({"rule": 1, "placed_records": 2}))
    );
    sealed.verify(&public).unwrap();

    // The sealer states the rule on an unmarked header too
    // (evidencebook#1336): provably unmarked, not unknown.
    let plain = seal_with(&header(), &key);
    assert_eq!(member(&plain), Some(json!({"rule": 1})));
    plain.verify(&public).unwrap();
}

#[test]
fn a_member_that_disagrees_with_its_header_is_refused() {
    let key = key();
    let public = key.verifying_key().to_bytes();
    let mut forged = seal_with(&placed(), &key);
    // The placed capsule under an unmarked header: the member says "stated".
    forged.header =
        capsule_emit_store::canonical::jcs(&serde_json::to_value(header()).unwrap()).unwrap();
    assert!(forged.verify(&public).is_err());
}
