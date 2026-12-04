# Het Atelier v7.53 — Independent Witness Checkpoint Publication Receipts

**GO-13: DRAFT / HOLD / DENY.** This implementation does not publish, transfer, synchronize, issue EDTR, activate roots, authorize release or deploy.

## Contract
`github-ledger-witness-checkpoint-publication-receipts.cjs` requires exactly **two separate original canonical Ed25519-signed receipt envelopes** for the *exact bytes* of the v7.52 witness-continuity checkpoint and one externally pinned publication SHA-256 digest. The same checkpoint and digest must appear in both envelopes. Each has a distinct 64-hex receipt ID, Ed25519 key, custodian ID, and declared operator domain.

The verifier reruns the original v7.52 checkpoint check and thus full v7.51 SHA-256 continuity, original v7.50 signatures and underlying receipt history. Signed receipt fields bind checkpoint ID/SHA-256, full continuity SHA-256, sequence/head, floor sequence/head, latest ledger sequence/head, publication digest, signer SPKI pin, operator/archive domain, canonical time and strictly HOLD/DENY-only fields.

Mandatory externally supplied inputs: current original evidence and its pins; distinct active, separately declared custodian trust records; externally pinned publication digest; and spent receipt IDs. Reject missing receipts, divergent receipts or pins, replay, signer/key/domain overlap with provided historical contexts, changed original bytes, invalid signature, forged authorization, noncanonical encoding and stale/future/pre-checkpoint acknowledgements.

Five extra regression scenarios were added to the existing mandatory Atelier DRAFT test suite.

## Limits
Cryptographic signatures and different declared domains do **not** prove actual public publication, outside custody, organizational independence, secure time, current revocation status or durable replay tracking. The output is read-only `HOLD / DENY` with `evidence_usable:false` and `remote_custody_proven:false`. GitHub CI PASS would not override GO-13.
