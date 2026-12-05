# Het Atelier v7.63 — Independent Publication Checkpoint Witness Continuity

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, external transfer or deployment is authorized.

## Verification contract
`github-publication-checkpoint-witness-continuity.cjs` verifies an append-only, SHA-256-linked canonical ledger of **original signed v7.62 publication-checkpoint witness observations**. Every record commits to its sequence/previous-entry SHA-256, observation ID and exact signed witness envelope SHA-256, witness signer ID/SPKI fingerprint, original v7.61 signed checkpoint ID/SHA-256, original v7.60 publication history SHA-256/sequence/head and historic floor, upstream witness/receipt-history anchors, publication digest, signed timestamp, receipt count and strict HOLD/DENY-only fields.

Each historical observation reruns the original v7.62 Ed25519 witness verifier, its v7.61 signed checkpoint and all lower-layer v7.60, v7.59, v7.58 and earlier proofs. Caller must supply a nonzero externally pinned minimum sequence/head of this ledger, latest v7.60 publication-history, v7.57 witness-history and v7.54 receipt-history sequence/head, publication digest, trusted time and a spent-observation registry.

Fail-closed checks cover duplicate or spent observations, duplicate signed envelopes, silent signer-key substitutions for a stable witness ID, historical publication-prefix forks and rollback, chronology reversal, exact original proof mismatch, broken predecessor or entry SHA-256, noncanonical data, forged GO and conflicting external current pins.

Five additional regression scenarios were added to the existing mandatory Atelier DRAFT validation test suite.

## Evidence limitations
The module verifies consistency of **caller-supplied** evidence; it does not prove real organizational independence, public/durable publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Every accepted result remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success cannot override GO-13.
