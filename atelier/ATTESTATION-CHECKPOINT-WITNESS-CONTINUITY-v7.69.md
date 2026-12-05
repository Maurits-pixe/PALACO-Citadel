# Het Atelier v7.69 — Independent Attestation Checkpoint Witness Continuity

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, remote transfer or deployment is authorized.

## Verification contract
`github-attestation-checkpoint-witness-continuity.cjs` verifies an append-only, SHA-256-linked canonical history of the **original v7.68 Ed25519 attestation-continuity-checkpoint witness observations**. Every record commits to a unique observation ID, the exact original signed envelope SHA-256, signer ID/SPKI fingerprint, original v7.67 checkpoint ID/SHA-256, complete v7.66 attestation history SHA-256/sequence/head and historical floor, v7.63 witness and v7.60 publication/older receipt-head anchors, signed time, preceding entry SHA-256 and immutable HOLD/DENY-only fields.

Each historical observation reruns the original v7.68 verifier, v7.67 checkpoint, all original v7.65 attestation envelopes and their upstream signed evidence. The caller must supply independently pinned nonzero continuity minimum sequence/head, latest v7.66 attestation-history, v7.63 witness-history, v7.60 publication-history and older witness/receipt-history sequence/head, publication digest, trusted time and a spent-observation registry.

Fail-closed controls include reused/spent observation ID, repeated signed envelope, silent key substitution under an existing witness ID, historical attestation-prefix forks/rollback, signed timestamp reversal, missing or tampered original proof bytes, broken predecessor or entry SHA-256, noncanonical signed history, forged GO and conflicting external latest pins.

Five additional regression scenarios were added to the existing mandatory Atelier DRAFT validation test suite.

## Evidence limitations
This verifier checks consistency of **caller-supplied** evidence; it does not prove organizational independence, actual durable off-site publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Every verified outcome retains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. GitHub CI success never overrides GO-13.
