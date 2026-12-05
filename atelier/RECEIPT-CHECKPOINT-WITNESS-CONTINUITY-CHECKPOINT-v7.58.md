# Het Atelier v7.58 — Independent Receipt Witness Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, production/public deployment, EDTR issuance, root activation, synchronization or transfer is authorized.

## Verification contract
`github-receipt-checkpoint-witness-continuity-checkpoint.cjs` verifies one domain-separated Ed25519 checkpoint over the **exact original canonical bytes** of the complete v7.57 receipt-checkpoint witness continuity history. It recursively re-verifies all original v7.56 signed witness observations, v7.55 checkpoint, v7.54 signed-receipt history, v7.53 double-signed receipts and all lower-layer attestations.

Signed fields bind the full original history SHA-256, sequence/head, a nonzero historical sequence/head floor, the latest v7.54 receipt-history anchor, v7.51 continuity anchor, v7.48 ledger anchor, publication digest, witness observation count, unique checkpoint ID, signer ID, canonical time and strictly HOLD/DENY-only fields. A *separately supplied exact latest v7.57 sequence/head pin* must match the verified evidence.

The verifier rejects original evidence tampering, missing upstream signed observations, checkpoint ID replay, mismatched original bytes, historical floor rollback or latest split-view, altered signature, untrusted signer SPKI, duplicated signer key/declared operator domain in supplied historical contexts, forged GO, noncanonical signed envelope and stale/future time.

Five regression scenarios are appended to the existing mandatory Atelier DRAFT test suite.

## Boundaries
Cryptographic consistency does not prove actual organizational independence, public/durable external anchor publication, secure time, current key revocation, remote custody or human authorization. All trust roots, pins and spent-ID registries are supplied by the caller and require separate governance. Every accepted result remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. GitHub CI PASS does not override GO-13.
