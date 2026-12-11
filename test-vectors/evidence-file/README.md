# Evidence-file vectors

Two evidence files (`evidence-bundle/v2`, draft-mih-zhang-agent-disclosure-bundle-00) saved by an
independent producer on the two nodes of a live run: one exchange, each node's own record at log
position 1, under that node's signed checkpoint. Each producer pads its log to 32 leaves before a
checkpoint, so the checkpoint's last leaf is padding, not a record.

Each file carries:

- the record, unchanged;
- the checkpoint, with its COSE form (`checkpoint.cose`);
- the record's inclusion proof under the checkpoint;
- a range proof over the log as it stood just after the record (`range_root`, size 1), bound to the
  checkpoint (size 63) by a consistency proof (`completeness_certificate.consistency_proof`).

**Both are negative vectors.** Each checkpoint's signature holds, but its
claims map is not in deterministic CBOR order, as the checkpoint format
requires: `checkpointed-local-log` (Rust) 0.2.0 and earlier wrote this order.
A verifier refuses them for that, and nothing in them shows the content was
changed after signing.

`python/tests/test_evidence_file_vectors.py` runs `check_evidence_file` on both
and expects:

- the `checkpoint` check to fail with `checkpoint_claims_not_deterministic`;
- the record, its producer signature and citation closure to pass;
- coverage and membership not to pass, since nothing ties them to an accepted
  checkpoint;
- the verdict INVALID.

The files are byte-for-byte as the producer saved them.
