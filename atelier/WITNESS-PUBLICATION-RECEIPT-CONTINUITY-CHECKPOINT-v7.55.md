# Het Atelier v7.55 — Independent Publication Receipt Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This read-only module does not publish, synchronize, transfer data, activate any trust root, issue EDTR or authorize release.

## Scope
`github-witness-publication-receipt-continuity-checkpoint.cjs` requires one independently signed, domain-separated Ed25519 checkpoint over the **exact original canonical bytes** of the complete v7.54 publication-receipt continuity ledger. It recursively re-verifies every original v7.53 double-signed receipt, the v7.52 signed checkpoint, v7.51 witness continuity, original v7.50 observations, v7.49 ledger checkpoint, v7.48 receipt history, and prior signed evidence.

The signed checkpoint binds exact ledger SHA-256, sequence/head, a nonzero sequence/head floor, latest upstream witness-continuity and receipt-ledger anchors, publication SHA-256 digest, original receipt count, unique checkpoint ID, signer ID, timestamp and compulsory HOLD/DENY-only fields. A separate externally provided latest ledger sequence/head pair must match the reverified original bytes.

The verifier rejects missing original receipts, reused checkpoint ID, altered envelope/Ed25519 signature, SPKI substitution, prior signer/custodian key or declared operator-domain overlap, broken floor or latest anchor, unauthorized GO, malformed/noncanonical JSON, and stale/future signed timestamps.

Five regression scenarios are appended to the existing mandatory Atelier DRAFT validation test file.

## Limitations
External pins and trust are supplied by the caller and must be corroborated independently. Correct crypto is not proof of actual off-site custody, independent organizations, durable publication, secure time or current revocation. Results remain `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not a release authorization.
