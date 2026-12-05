# Het Atelier v7.56 — Independent Receipt Continuity Checkpoint Witness

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, credential issuance, trust-root activation, automatic synchronization, external transfer or public deployment.

## Scope
`github-receipt-continuity-checkpoint-witness.cjs` requires one independently signed, domain-separated Ed25519 witness over the **exact original signed v7.55 checkpoint envelope**. It re-verifies the original v7.55 checkpoint, entire v7.54 publication-receipt continuity ledger, original v7.53 dual-signed receipt pairs, v7.52 signed checkpoint, v7.51 witness history, and all lower-layer attestations.

The signed witness binds unique observation ID, checkpoint ID, exact checkpoint SHA-256, full receipt-history SHA-256 and sequence/head, historic receipt-history floor, current witness-continuity and receipt-ledger anchors, publication SHA-256 digest, original receipt count, canonical UTC timestamp and strict HOLD/DENY-only fields.

Fail-closed checks cover: original checkpoint mutation, exact anchor mismatch, witness replay, noncanonical signed envelope, invalid Ed25519 signature or SPKI pin, signer key/declared operator overlap with checkpoint signer and earlier custodians, forged release approval and future/stale/pre-checkpoint times. Five new regression scenarios run in the existing mandatory Atelier DRAFT test suite.

## Evidence limitations
Distinct keys and declared operator domains alone **do not** prove actual organizational independence, public anchor availability, live key revocation, secure time, off-site custody or durable replay tracking. Caller-provided trust, pin and replay registries require separate audit. Every result remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. Passing CI is not release authorization.
