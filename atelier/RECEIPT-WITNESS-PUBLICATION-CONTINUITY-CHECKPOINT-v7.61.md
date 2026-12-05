# Het Atelier v7.61 — Independent Witness Publication Receipt Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, external transfer or deployment is authorized.

## Verification contract
`github-receipt-witness-publication-continuity-checkpoint.cjs` requires one independently signed, domain-separated Ed25519 checkpoint over the **exact original canonical bytes** of the complete v7.60 double-signed receipt continuity history. Every original v7.59 receipt pair, v7.58 checkpoint, v7.57 witness history, and lower-layer signed evidence is recursively reverified.

Signed checkpoint fields bind original history SHA-256, sequence/head, a nonzero historical sequence/head floor, original v7.57 witness-history and v7.54 receipt-history head/sequence, publication SHA-256, receipt count, unique checkpoint ID, signer ID, canonical timestamp and immutable HOLD/DENY-only fields. A separately supplied exact latest v7.60 sequence/head pin must match.

Fail-closed controls include altered original evidence, signed-field mismatch, historical rollback or split-view against separately supplied floor/latest pins, replayed checkpoint ID, invalid Ed25519 signature or SPKI pin, signer key/declared operator-domain overlap with original supplied custodians, forged GO, noncanonical signed envelope, and stale/future time.

Five new regressions were added to the existing mandatory Atelier DRAFT test suite. Also corrected a v7.60 negative test to allow the earlier exact-original-byte refusal, which previously caused one assertion failure even though the fork was rejected.

## Boundaries
Cryptographic consistency does not prove actual independent custody, publicly durable publication, secure time or current revocation. Trusted external pins, signer trust and replay registries remain caller responsibilities. The verifier returns `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success never overrides GO-13.
