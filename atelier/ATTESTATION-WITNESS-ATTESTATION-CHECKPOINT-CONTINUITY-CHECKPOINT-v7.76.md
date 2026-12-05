# Het Atelier v7.76 — Independent Attestation Witness Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This is read-only verification only. No merge, credential issuance, trust-root activation, synchronization, remote transfer or public deployment is authorized.

## Verification contract
`github-attestation-witness-attestation-checkpoint-continuity-checkpoint.cjs` requires one independently signed, domain-separated Ed25519 checkpoint of the **exact original canonical bytes** of the complete v7.75 witness-continuity register. Every original v7.74 Ed25519 witness is rechecked, including its v7.73 signed checkpoint, v7.72 attestation history, v7.71 attestations, and the complete earlier signed evidence chain.

The signed checkpoint binds its ID, signer ID, original v7.75 register SHA-256, sequence/head, independently supplied nonzero historical sequence/head floor and latest sequence/head, original v7.72 attestation-history head, upstream v7.70 witness and older publication/receipt heads, publication digest, witness observation count, UTC timestamp and strict HOLD/DENY-only fields. A distinct active Ed25519 SPKI fingerprint and declared operator domain must not overlap earlier witnesses, attesters or custodians.

Fail-closed checks cover forged GO, modified original evidence bytes, signed-field mismatch, invalid signature or pinned SPKI, historical key/operator overlap, replayed checkpoint ID, rollback, external split-view, noncanonical signed envelope and stale/future time. Five regressions were appended to mandatory Atelier DRAFT validation.

## Evidence boundary
Signer trust, external anchors and spent-ID registries are caller-provided. This verifier does not establish actual organizational independence, public/durable publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Verified output remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not a GO authorization.
