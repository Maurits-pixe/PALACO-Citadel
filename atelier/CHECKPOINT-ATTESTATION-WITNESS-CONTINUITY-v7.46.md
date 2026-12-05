# Het Atelier v7.46 — Checkpoint Attestation Witness Continuity Checkpoint

**State:** DRAFT / HOLD / DENY (GO-13). No merge, production deploy, public publication, trust-root activation, EDTR issuance, synchronization or transfer.

## Review-only contract

`github-checkpoint-attestation-witness-continuity-checkpoint.cjs` validates an Ed25519-signed, domain-separated checkpoint over the **exact original canonical bytes** of a v7.45 witness continuity history. It re-runs the full v7.45 witness and v7.43 signed-attestation verification, requires an externally supplied nonzero historical floor, a separate exact external history-head pin, and five exact current upstream sequence/head pins.

The signed checkpoint binds the SHA-256 digest of the complete history bytes, terminal sequence and SHA-256 entry head, historical floor, five upstream anchors, signer identifier, unique checkpoint ID, canonical timestamp, and strictly HOLD/DENY-only fields. It rejects signer-key/operator-domain reuse detectable in provided historical contexts, changed original bytes, invalid signatures, noncanonical envelopes, stale or future timestamps, substituted public keys, externally spent IDs and forked or rolled-back history.

The verifier never issues proofs of organizational independence, actual independent pin publication, current live revocation, secure time, durable replay storage, off-site custody, authorization or release. A separate human and operational security review remains required.

## Regression coverage

Five additional tests are appended to `github-checkpoint-attestation-witness-continuity.test.cjs`, which is already mandatory in `atelier-validation.yml`: successful HOLD-only signature; byte modification and rollback; signature forgery and GO; signer substitution and replay; upstream split-view, noncanonical encoding and stale checkpoint.

**Acceptance:** GitHub CI PASS is necessary, but not sufficient for changing GO-13; HOLD/DENY stays binding.
