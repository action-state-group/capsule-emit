//! The disclosure pack profile's vectors, the Go store's copies
//! (`go/store/testdata/disclosure-pack`), and the schema constraints and
//! reading edges they do not cover.

use capsule_emit_store::policy_check::{
    policy_check_with_log, DisclosurePack, PolicyCheckInput, PolicyEvidence, PolicyLogEvidence,
    PolicyMismatchFinding, PolicyStatus, RetainedPolicy, FINDING_POLICY_MISMATCH,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn vector_bytes(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../go/store/testdata/disclosure-pack/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn vector(name: &str) -> Value {
    serde_json::from_slice(&vector_bytes(name)).unwrap()
}

fn items(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}

fn str_of(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

fn known() -> Vec<String> {
    items(&vector("check-cases.json")["known_definitions"])
        .iter()
        .map(|d| str_of(&d["digest"]))
        .collect()
}

fn parse(member: &Value) -> bool {
    DisclosurePack::parse(&serde_json::to_vec(member).unwrap()).is_ok()
}

#[test]
fn members_are_read_or_refused_as_the_schema_says() {
    let members = vector("members.json");
    assert_eq!(items(&members["valid"]).len(), 11);
    assert_eq!(items(&members["refused"]).len(), 39);
    for case in items(&members["valid"]) {
        let name = str_of(&case["name"]);
        let octets = serde_json::to_vec(&case["member"]).unwrap();
        let pack = DisclosurePack::parse(&octets).unwrap_or_else(|e| panic!("{name}: {e}"));
        pack.validate().unwrap();
        let canonical = capsule_emit_store::canonical::json_digest(&case["member"]).unwrap();
        assert_eq!(
            pack.digest().unwrap(),
            canonical,
            "{name}: every member is kept"
        );
    }
    for case in items(&members["refused"]) {
        assert!(!parse(&case["member"]), "{}", case["name"]);
    }
}

#[test]
fn the_signed_files_have_the_stated_digests() {
    let cases = vector("digests.json");
    assert_eq!(items(&cases).len(), 3);
    for case in items(&cases) {
        let octets = vector_bytes(case["file"].as_str().unwrap());
        assert_eq!(
            hex::encode(Sha256::digest(&octets)),
            str_of(&case["file_digest"])
        );
        let file: Value = serde_json::from_slice(&octets).unwrap();
        let member = serde_json::to_vec(&file["policy"]).unwrap();
        let pack = DisclosurePack::parse(&member).unwrap();
        assert_eq!(pack.digest().unwrap(), str_of(&case["policy_digest"]));
    }
}

fn input_of(case: &Value) -> PolicyCheckInput {
    let retained = case
        .get("retained")
        .filter(|r| !r.is_null())
        .map(|r| RetainedPolicy {
            policy_digest: str_of(&r["policy_digest"]),
            subjects: items(&r["subjects"]).iter().map(str_of).collect(),
            policy: serde_json::to_vec(&r["policy"]).unwrap(),
            log_id: r["log_id"].as_str().unwrap_or_default().into(),
        });
    PolicyCheckInput {
        retained,
        request: serde_json::to_vec(&case["request"]).unwrap(),
        reason: str_of(&case["reason"]),
        evidence: serde_json::from_value::<Option<PolicyEvidence>>(case["evidence"].clone())
            .unwrap()
            .unwrap_or_default(),
        known_definitions: known(),
        request_digest: "request".into(),
        refusal_digest: "refusal".into(),
    }
}

#[test]
fn every_check_case_gets_its_expected_status_and_finding() {
    let cases = vector("check-cases.json");
    let cases = items(&cases["cases"]);
    assert_eq!(cases.len(), 180);
    for case in cases {
        let name = str_of(&case["name"]);
        let input = input_of(case);
        // What the asker shows about the log sits in the same evidence object.
        let log = serde_json::from_value::<Option<PolicyLogEvidence>>(case["evidence"].clone())
            .unwrap()
            .unwrap_or_default();
        let got = policy_check_with_log(&input, &log);
        let status = serde_json::to_value(got.status).unwrap();
        assert_eq!(status, case["expect"], "{name}: {}", got.why);
        // A mismatch that needed the carriage statement says it rests on it.
        if case["expect"] == "MISMATCH" {
            assert_eq!(
                got.why
                    .contains("rests on the asker's own statement that its carriage authenticated"),
                log.carriage_authenticated,
                "{name}: {}",
                got.why
            );
        }
        let want = (got.status == PolicyStatus::Mismatch).then(|| PolicyMismatchFinding {
            finding: FINDING_POLICY_MISMATCH.into(),
            policy_digest: input.retained.as_ref().unwrap().policy_digest.clone(),
            request_digest: "request".into(),
            refusal_digest: "refusal".into(),
        });
        assert_eq!(got.finding, want, "{name}");
    }
}

/// A valid member to break one constraint at a time.
fn member() -> Value {
    let budget = json!({"asks": null, "per": "P7D", "placeholder": true});
    json!({
        "profile": "disclosure-pack/0",
        "baseline": "disclosure-baseline@1",
        "private": ["amounts", "counterparty_identities", "exact_timestamps", "free_text",
                    "other_customers", "payload_content", "reasoning"],
        "tiers": {
            "stranger": {"answers": ["checkpoints"], "budget": budget},
            "identified": {"answers": [], "budget": budget},
            "counterparty": {"answers": ["record"], "budget": budget},
            "under_contract": {"answers": []},
        },
        "judged": [],
        "max_request_bytes": 65536,
    })
}

fn with(pointer: &str, value: Value) -> Value {
    let mut m = member();
    let (parent, name) = pointer.rsplit_once('/').unwrap();
    m.pointer_mut(parent)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(name.into(), value);
    m
}

#[test]
fn schema_constraints_hold_one_at_a_time() {
    assert!(parse(&member()));
    let per = "/tiers/identified/budget/per";
    for good in ["P1D", "PT1S", "P1DT2H3M4S", "PT1H1S", "PT10M", "P0DT1M"] {
        assert!(parse(&with(per, json!(good))), "{good}");
    }
    for bad in [
        "P", "PT", "P1DT", "P0D", "PT0H0M", "P1H", "PT1S1M", "P1M", "7D", "P-1D", "P1.5D",
        "P1DT1D", "PD", "PT1HT1M",
    ] {
        assert!(!parse(&with(per, json!(bad))), "{bad}");
    }
    // One-way rules: shared may come with no limit, and an empty
    // under_contract may have a budget.
    let budget = "/tiers/stranger/budget";
    assert!(parse(&with(
        budget,
        json!({"asks": null, "per": "P7D", "placeholder": true, "shared": true})
    )));
    assert!(parse(&with(
        "/tiers/under_contract/budget",
        json!({"asks": 1, "per": "P7D", "placeholder": true})
    )));
    let digest = "a".repeat(64);
    assert!(parse(&with("/tiers/identified/answers", json!([digest]))));
    for (pointer, value) in [
        ("/profile", json!(1)),
        ("/private", json!("amounts")),
        ("/private", json!([1])),
        ("/judged", json!({})),
        (
            "/judged",
            json!([{"id": "", "pack": "p", "version": "1", "digest": digest}]),
        ),
        (
            "/judged",
            json!([{"id": "i", "pack": "p", "version": "1", "digest": "x"}]),
        ),
        ("/max_request_bytes", json!(9_007_199_254_740_992u64)),
        ("/settings", json!([])),
        ("/settings", json!(null)),
        ("/settings", json!({"ratio": 1.5})),
        ("/tiers/stranger/answers", json!("checkpoints")),
        ("/tiers/identified/answers", json!(["A".repeat(64)])),
        ("/tiers/identified/budget", json!(null)),
        ("/tiers/stranger/budget/shared", json!(false)),
    ] {
        assert!(!parse(&with(pointer, value.clone())), "{pointer} {value}");
    }
    let mut spare = member();
    spare["private"].as_array_mut().unwrap().push(json!("Name"));
    assert!(!parse(&spare));
}

#[test]
fn numbers_and_names_are_read_as_go_reads_them() {
    let text = serde_json::to_string(&member()).unwrap();
    let of = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        DisclosurePack::parse(text.replacen(from, to, 1).as_bytes())
    };
    let bytes = "\"max_request_bytes\":65536";
    for number in ["1.0", "1e3", "-0", "0"] {
        assert!(
            of(bytes, &format!("\"max_request_bytes\":{number}")).is_err(),
            "{number}"
        );
    }
    let settings = |n: &str| {
        of(
            bytes,
            &format!("{bytes},\"settings\":{{\"n\":{n},\"s\":\"-0\"}}"),
        )
    };
    let zero = settings("0").unwrap().digest().unwrap();
    assert_eq!(settings("-0").unwrap().digest().unwrap(), zero);
    assert!(settings("-0.0").is_err());
    assert!(of("\"asks\":null", "\"asks\":-0,\"shared\":true").is_ok());
    // A repeated name at any depth, or a name in another case, is refused.
    assert!(of(bytes, &format!("{bytes},{bytes}")).is_err());
    assert!(settings("{\"a\":1,\"a\":1}").is_err());
    assert!(of("\"judged\"", "\"Judged\"").is_err());
    assert!(DisclosurePack::parse(b"{} {}").is_err());
    // Not JSON, whatever its `-0` would read as.
    assert!(settings("1-0").is_err());
    // An object is not a number, whatever its member is called.
    let private = r#"{"$serde_json::private::Number":"65536"}"#;
    assert!(of(bytes, &format!("\"max_request_bytes\":{private}")).is_err());
    let kept = settings(private).unwrap().digest().unwrap();
    assert_ne!(kept, settings("65536").unwrap().digest().unwrap());
    // The member, `settings` and 126 arrays are the deepest Go's JCS takes.
    let nested = |n: usize| settings(&format!("{}{}", "[".repeat(n), "]".repeat(n)));
    assert!(nested(126).is_ok());
    assert!(nested(127).is_err());
    assert!(DisclosurePack::parse(b"\xff").is_err());
}

/// A refusal of a record the asker proves it is the counterparty of, which
/// the member answers, under `profile`.
fn refused(policy: Value, request: &str) -> PolicyStatus {
    // The asker shows a record naming it in the log that answered, and that the
    // carriage authenticated the request, which a counterparty-only refusal needs.
    let log: PolicyLogEvidence = serde_json::from_value(json!({
        "included": [{"record": "r", "checkpoint": "c"}],
        "carriage_authenticated": true,
    }))
    .unwrap();
    policy_check_with_log(
        &PolicyCheckInput {
            retained: Some(RetainedPolicy {
                policy_digest: "p".into(),
                subjects: vec!["record".into(), "checkpoints".into()],
                policy: serde_json::to_vec(&policy).unwrap(),
                log_id: "L".into(),
            }),
            request: request.as_bytes().to_vec(),
            reason: "not_authorized".into(),
            evidence: serde_json::from_value(json!({
                "authenticated": true,
                "records": [{"record": "r", "signed_by": "responder", "counterparty": "asker"}],
                "checkpoints": [{"checkpoint": "c", "signed_by": "responder", "log_id": "L"}],
            }))
            .unwrap(),
            ..Default::default()
        },
        &log,
    )
    .status
}

#[test]
fn the_request_and_the_member_are_read_strictly() {
    use PolicyStatus::{Match, Mismatch, NotChecked};
    let v1 = r#""profile":"evidence-interop/1""#;
    let plain = format!(r#"{{"subject":{{"record":"r"}},{v1}}}"#);
    assert_eq!(refused(member(), &plain), Mismatch);
    assert_eq!(
        refused(with("/max_request_bytes", json!(1)), &plain),
        NotChecked
    );
    let deep = format!("{}{}", "[".repeat(129), "]".repeat(129));
    for unreadable in [
        r#"[]"#.to_string(),
        r#"{"subject":{}}"#.to_string(),
        r#"{"subject":{"record":1}}"#.to_string(),
        r#"{"subject":{"record":"r","range":1}}"#.to_string(),
        r#"{"subject":{"record":"r"},"derivation":1}"#.to_string(),
        r#"{"subject":{"record":"r"}"#.to_string(),
        // What Go reads leniently: a name repeated or in another case, a
        // number with no canonical form, deep nesting.
        format!(r#"{{"subject":{{"record":"r"}},"subject":{{"record":"r"}},{v1}}}"#),
        format!(r#"{{"Subject":{{"record":"r"}},{v1}}}"#),
        format!(r#"{{"subject":{{"record":"r"}},{v1},"x":1.5}}"#),
        format!(r#"{{"subject":{{"record":"r"}},{v1},"x":1e400}}"#),
        format!(r#"{{"subject":{{"record":"r"}},{v1},"x":1-0}}"#),
        format!(r#"{{"subject":{{"record":"r"}},{v1},"x":{deep}}}"#),
    ] {
        // A member whose cap would admit any of them.
        let open = with("/max_request_bytes", json!(131_072));
        assert_eq!(refused(open, &unreadable), NotChecked, "{unreadable}");
    }
    // The request object and 127 arrays are the deepest it measures.
    let nested = |n: usize| {
        let x = format!("{}{}", "[".repeat(n), "]".repeat(n));
        let request = format!(r#"{{"subject":{{"record":"r"}},{v1},"x":{x}}}"#);
        refused(member(), &request)
    };
    assert_eq!(nested(127), Mismatch);
    assert_eq!(nested(128), NotChecked);
    // A member that is not a pack: only "off" makes a record refusal match.
    let earlier = |policy: &str| {
        let policy: Value = serde_json::from_str(policy).unwrap();
        refused(policy, &plain)
    };
    assert_eq!(earlier(r#"{"share_history_segments":"off"}"#), Match);
    for unread in [
        r#"{"share_history_segments":"off","Share_History_Segments":"peers"}"#,
        r#"{"share_history_segments":"off","profile":1e400}"#,
        r#"{"stranger_safe":[1]}"#,
        "null",
        "[]",
        r#"{"profile":1}"#,
        r#"{"profile":"disclosure-pack/9"}"#,
    ] {
        assert_eq!(earlier(unread), NotChecked, "{unread}");
    }
}
