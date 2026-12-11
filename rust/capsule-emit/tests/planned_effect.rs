//! Every status, attestation and digest combination `seal` accepts yields a
//! record the Agent Action Capsule verifier accepts (capsule-evidence#797).

mod common;

use agent_action_capsule::verify::verify;
use capsule_emit::capsule::{seal, seal_body, CapsuleInput, SealError};

fn input(status: &str, attestation: &str) -> CapsuleInput {
    let mut input = common::capsule_input("planned-effect", 1, None);
    input.effect_status = status.into();
    input.effect_attestation = attestation.into();
    input.effect_request_digest = None;
    input.effect_response_digest = None;
    input
}

#[test]
fn every_accepted_effect_verifies() {
    let valid = "c".repeat(64);
    let digests = [None, Some(valid.as_str()), Some("n/a")];
    let statuses = [
        "planned",
        "dispatched",
        "confirmed",
        "failed",
        "reverted",
        "approved",
        "",
    ];
    for status in statuses {
        for attestation in ["", "runtime_claimed", "gate_executed"] {
            for request in digests {
                for response in digests {
                    let mut input = input(status, attestation);
                    input.effect_request_digest = request.map(str::to_string);
                    input.effect_response_digest = response.map(str::to_string);
                    let row = format!("{status:?} {attestation:?} {request:?} {response:?}");

                    let well_formed = request != Some("n/a") && response != Some("n/a");
                    let accepted = well_formed
                        && match status {
                            "planned" => {
                                attestation.is_empty() && request.is_none() && response.is_none()
                            }
                            "dispatched" => response.is_none(),
                            "confirmed" => response.is_some(),
                            _ => true,
                        };

                    let capsule = match seal(&input) {
                        Ok(capsule) => capsule,
                        Err(err) => {
                            assert!(!accepted, "{row}: refused: {err}");
                            assert!(matches!(err, SealError::EffectInvariant(_)), "{row}");
                            continue;
                        }
                    };
                    assert!(accepted, "{row}: sealed");
                    let result = verify(&capsule, None);
                    assert!(result.ok, "{row}: {:?}", result.findings);
                    let written = capsule["effect"]
                        .get("effect_attestation")
                        .and_then(|v| v.as_str());
                    let expected = (status != "planned").then_some(attestation);
                    assert_eq!(written, expected, "{row}");
                }
            }
        }
    }
}

/// `seal_body` is public and callers finish the seal themselves, so it holds
/// the same rule.
#[test]
fn seal_body_omits_or_refuses_a_planned_attestation() {
    let body = seal_body(&input("planned", "")).unwrap();
    let effect = body["effect"].as_object().unwrap();
    for member in ["effect_attestation", "request_digest", "response_digest"] {
        assert!(!effect.contains_key(member), "{member} must be absent");
    }

    assert!(matches!(
        seal_body(&input("planned", "runtime_claimed")),
        Err(SealError::EffectInvariant(_))
    ));
}
