# Het Atelier v7.47 — Checkpoint Publication & Independent Receipt Verification

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. It does not publish checkpoints, issue credentials, activate roots, synchronize, transfer data, merge, or authorize release.

## Contract
`github-checkpoint-publication-receipts.cjs` re-verifies the original v7.46 Ed25519 checkpoint, the entire v7.45 history, and underlying signed evidence. It requires two original, canonical Ed25519-signed receipt envelopes (exactly two), two separately pinned active custodians, a caller-provided independent SHA-256 publication digest pin, and an external exact history head.

Each receipt signs the domain-separated exact checkpoint envelope SHA-256, checkpoint ID, original history SHA-256, history sequence/head, publication digest, unique receipt ID, custodian signer fingerprint, declared custodian and operator domains, timestamp and HOLD/DENY-only fields. Fails closed for missing evidence, replay/spent identifiers, conflicting digests, substituted checkpoint bytes, invalid signature, noncanonical data, stale/future/pre-checkpoint acknowledgements, key/operator overlap or missing/ambiguous independent digest pin.

Six negative/positive regression scenarios are appended to the already-required `github-checkpoint-attestation-witness-continuity.test.cjs` in the Atelier DRAFT workflow.

## Limits and safety
Signed receipts prove *cryptographic consistency of supplied records*, not actual outside publication, operational independence, external pin provenance, live key revocation, secure time or durable custody. The `remote_custody_proven` flag remains `false`; all decisions remain `HOLD` and `DENY`. The no-deployment/no-root-activation GO-13 boundary remains mandatory.
