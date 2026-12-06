// SPDX-License-Identifier: Apache-2.0

//! The subject bundles of the shared vectors (testdata/subject, written by
//! the Go package's subject_vectors_test.go; evidencebook#1012): each one
//! verifies, or is refused, as Go says, with the same level, members and held
//! digests, and the same subjects each record is a member of. The admission
//! vectors (admission.json) are replayed by `subject`'s own tests, which
//! reach the index's crate-internal hashing.

use std::path::PathBuf;

use capsule_emit_store::subject_bundle::{subjects_of_bundle, verify_subject_bundle};
use serde_json::Value;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../go/store/testdata/subject")
}

fn read(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(dir().join(name)).unwrap()).unwrap()
}

#[test]
fn bundles_verify_as_go_says() {
    let manifest = read("vectors.json");
    let vectors = manifest["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 15, "the manifest lists every bundle");
    for v in vectors {
        let file = v["file"].as_str().unwrap();
        let data = std::fs::read(dir().join(file)).unwrap();
        let got = verify_subject_bundle(&data);
        assert_eq!(
            got.is_ok(),
            v["valid"].as_bool().unwrap(),
            "{file}: {:?}",
            got.as_ref().err()
        );
        let Ok(got) = got else { continue };
        assert_eq!(got.form, v["form"].as_str().unwrap(), "{file}");
        assert_eq!(got.level, v["level"].as_str().unwrap(), "{file}");
        assert_eq!(
            got.subject.subject_id,
            v["subject_id"].as_str().unwrap(),
            "{file}"
        );
        assert_eq!(
            got.member_count as u64,
            v["member_count"].as_u64().unwrap(),
            "{file}"
        );
        assert_eq!(got.closed, v["closed"].as_bool().unwrap_or(false), "{file}");
        let held: Vec<String> = v["held_by_digest"]
            .as_array()
            .map(|a| a.iter().map(|d| d.as_str().unwrap().to_string()).collect())
            .unwrap_or_default();
        assert_eq!(got.held_by_digest, held, "{file}");
        let want: serde_json::Map<String, Value> =
            v["subjects_of"].as_object().cloned().unwrap_or_default();
        let have = got
            .bundle
            .as_ref()
            .map(subjects_of_bundle)
            .unwrap_or_default();
        assert_eq!(
            serde_json::to_value(have).unwrap(),
            Value::Object(want),
            "{file}"
        );
    }
}
