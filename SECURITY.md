# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**. Do not put any detail of
a suspected vulnerability in a public issue, pull request or discussion.

- **Ask for a private contact:** open a public
  [issue](https://github.com/action-state-group/capsule-emit/issues/new) titled
  "Security contact request" that says only that you have a security report
  to send. A maintainer replies with a private channel for the details.
- **Email:** security@actionstate.ai with `[capsule-emit security]` in the subject.

GitHub private vulnerability reporting is not enabled on this repository. We aim
to acknowledge reports within 72 hours.

## Scope (highest-priority classes)

- **Content leakage on the anchor path.** The anchor client MUST submit a
  **digest only** — never operator/vendor/payload content. Any path that puts raw
  business content on the wire is the **highest-priority** issue.
- **Forgeable evidence.** A capsule that verifies but should not, a
  confirmed-effect binding that can be forged (a *dispatched* attempt presented as
  a *confirmed* effect), or a chain link that can be spoofed.
- **Digest / canonicalization issues.** A collision or canonicalization mismatch
  that lets two different payloads share a `capsule_id`.
- **Parser / resource issues** in the ledger or manifest readers (memory-safety,
  resource exhaustion).

## Out of scope

Verification logic lives in the separate
[`agent-action-capsule`](https://github.com/action-state-group/agent-action-capsule)
package — report verifier bypasses there. Ambiguities or honest-but-misleading
prose about standards status are not security issues — raise those as public
issues or on the SCITT mailing list.

## Supported versions

The latest released version receives fixes.
