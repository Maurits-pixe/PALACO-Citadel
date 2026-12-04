# Het Atelier v7.52 — Independent Witness Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, production/public deployment, credential issuance, trust-root activation, synchronization, remote transfer, or automatic publication is authorized.

## Verification contract

`github-ledger-witness-continuity-checkpoint.cjs` validates one separately signed, domain-separated Ed25519 checkpoint over **exact canonical bytes** of the complete v7.51 receipt-ledger witness continuity history. It re-verifies the original v7.51 SHA-256 chain, signed v7.50 observations, v7.49 ledger checkpoint, v7.48 original receipt ledger, v7.47 dual signatures, and all lower-layer attestations.

The signed checkpoint binds the SHA-256 of exact v7.51 history bytes, terminal sequence and entry hash, nonzero historical sequence/head floor, external latest ledger and history anchors, publication digest, witness observation count, unique checkpoint ID, signer ID, canonical time, and mandatory HOLD/DENY-only fields. Caller supplies a *separate exact externally pinned history-head pair*; the verifier rejects rollback or split-view against that pair.

Fail-closed checks cover missing or noncanonical original evidence, signed-field mismatch, invalid Ed25519 signature or SPKI pin, reused checkpoint ID, manipulated continuity floor, upstream proof changes, conflicting end hash, stale or future timestamps, unauthorized GO, and signer key/operator-domain reuse detectable in provided historical contexts.

Five new regressions were added to the already mandatory `github-checkpoint-attestation-witness-continuity.test.cjs` suite.

## Evidence limitations

Caller-supplied pins, signer trust and replay registries do not independently establish organizational independence, actual outside custody, durable publication, fresh revocation, secure time or human authorization. All outputs are review-only with `decision:HOLD`, `publication:DENY`, `release_approved:false`, and `evidence_usable:false`.
