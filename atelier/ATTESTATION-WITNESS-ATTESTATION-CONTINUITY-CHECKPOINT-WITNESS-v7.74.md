# Het Atelier v7.74 — Independent Attestation Continuity Checkpoint Witness

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, external transfer or deployment is authorized.

## Verification contract
`github-attestation-witness-attestation-continuity-checkpoint-witness.cjs` requires one independently signed, domain-separated Ed25519 witness over the **exact original signed v7.73 checkpoint bytes**, plus a caller-supplied independent SHA-256 pin over those same bytes. It reruns v7.73 signed-checkpoint verification over the full original v7.72 signed-attestation history, all original v7.71 attestations, the v7.70 checkpoint and earlier signed evidence.

The signed witness binds unique observation ID, witness ID, exact v7.73 checkpoint ID/SHA-256, full original attestation-history SHA-256/sequence/head and historic floor, upstream witness/publication/receipt-history heads, publication digest, original attestation count, canonical UTC timestamp and strict HOLD/DENY-only fields. A distinct active Ed25519 SPKI fingerprint and separately declared operator domain must not overlap the original checkpoint signer or earlier supplied historical signers. A caller-provided spent-observation registry blocks replay.

Fail-closed checks cover original checkpoint byte tampering, missing/divergent independently supplied checkpoint SHA-256, invalid Ed25519 signature or SPKI, historical key/operator overlap, replay, altered signed anchor fields, forged GO, noncanonical signed envelope and stale/future/pre-checkpoint witness time.

Five regression scenarios are appended to the mandatory Atelier DRAFT validation test suite.

## Evidence limitations
The externally supplied pins and signer trust do not prove actual organizational independence, public/durable publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Every verified result retains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not a GO authorization.
