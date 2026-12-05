# Het Atelier v7.70 — Independent Attestation Witness Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** Read-only verification; no merge, publication, credential issuance, activation, synchronization or transfer is authorized.

## Verification
`github-attestation-checkpoint-witness-continuity-checkpoint.cjs` requires one independently signed, domain-separated Ed25519 checkpoint over **exact canonical original v7.69 witness-continuity history bytes**. It re-verifies the full v7.69 chain, each v7.68 signed witness, the v7.67 checkpoint, all v7.65 original attestations and earlier signed evidence.

The signed envelope commits to: checkpoint ID, signer ID, original witness-history SHA-256, sequence/head, a nonzero historical sequence/head floor, current v7.66 attestation-history sequence/head, v7.63 witness and v7.60 publication/receipt history anchors, publication digest, observation count, UTC timestamp and mandatory HOLD/DENY-only fields. Separately supplied, trusted latest history sequence/head and historical minimum are both checked; original signers and declared operator domains are excluded from the new checkpoint trust role.

Fail-closed checks cover forged authorization, mutated original history or witness bytes, replayed checkpoint ID, signed-field mismatch, invalid Ed25519 signature or pinned SPKI, historical key/operator overlap, noncanonical signed envelope, rollback, independently pinned split-view, stale/future time and missing original evidence. Five regressions were appended to the mandatory Atelier DRAFT test suite.

## Evidence boundary
Signer-role separation and externally supplied pins alone do not prove actual organizational independence, public/durable publication, secure time, current key revocation, actual remote custody or durable replay tracking. Verified output remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not authorization.
