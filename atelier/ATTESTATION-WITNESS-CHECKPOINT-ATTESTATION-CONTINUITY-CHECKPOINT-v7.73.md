# Het Atelier v7.73 — Independent Attestation Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This is a read-only verification module. No merge, credential issuance, trust-root activation, synchronization, remote transfer or public deployment is authorized.

## Verification contract
`github-attestation-witness-checkpoint-attestation-continuity-checkpoint.cjs` requires a separately signed, domain-separated Ed25519 checkpoint of the **exact original canonical bytes** of the complete v7.72 attestation-continuity ledger. The verifier rechecks the full original history, every v7.71 Ed25519 attestation, the v7.70 signed checkpoint and all earlier signed evidence.

The signed checkpoint binds its ID, signer ID, original v7.72 ledger SHA-256, sequence/head, a nonzero externally pinned historical floor, v7.69 witness-history head, earlier publication and receipt-history anchors, digest, attestation count, canonical UTC timestamp and strict HOLD/DENY-only fields. A separately supplied exact latest v7.72 sequence/head pin is checked after complete verification.

The checkpoint signer must have a distinct trusted Ed25519 SPKI fingerprint and declared operator domain compared with original supplied custodians, witnesses and attesters. Fail-closed checks cover forged authorization, mutated original evidence, signed-field mismatch, invalid signature or SPKI, historical key/operator overlap, replayed checkpoint ID, rollback, external split-view, noncanonical signed envelope and stale/future time.

Five additional regression scenarios were added to the mandatory Atelier DRAFT validation test file.

## Evidence limitations
The evidence, public keys, external pins and replay registries remain caller-provided. The module does not independently prove legitimate third-party independence, durable off-site publication, secure time, current key revocation, actual remote custody or persistent replay state. Accepted results retain `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. GitHub CI success never overrides GO-13.
