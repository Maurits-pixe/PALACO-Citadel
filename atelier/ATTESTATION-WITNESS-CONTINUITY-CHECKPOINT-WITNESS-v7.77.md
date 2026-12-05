# Het Atelier v7.77 — Independent Attestation Witness Continuity Checkpoint Witness

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, external transfer or deployment is authorized.

## Verification contract
`github-attestation-witness-continuity-checkpoint-witness.cjs` requires one independently signed, domain-separated Ed25519 witness over the **exact original signed v7.76 checkpoint bytes**, plus a caller-supplied independent SHA-256 pin over those same bytes. It reruns v7.76 signed-checkpoint verification over the full original v7.75 witness-history chain, every original v7.74 witness, v7.73 signed checkpoint, v7.72 attestation history and all earlier signed evidence.

The signed witness binds unique observation ID, witness ID, exact v7.76 checkpoint ID/SHA-256, full original witness-history SHA-256/sequence/head and historic floor, upstream attestation/witness/publication/receipt-history heads, publication digest, witness observation count, canonical UTC timestamp and strict HOLD/DENY-only fields. A distinct active Ed25519 SPKI fingerprint and separately declared operator domain must not overlap the original checkpoint signer or earlier supplied historical signers. A caller-provided spent-observation registry blocks replay.

Fail-closed checks cover original checkpoint byte tampering, missing/divergent independently supplied checkpoint SHA-256, invalid Ed25519 signature or SPKI, historical key/operator overlap, replay, altered signed anchor fields, forged GO, noncanonical signed envelope and stale/future/pre-checkpoint witness time.

Five regression scenarios are appended to the mandatory Atelier DRAFT validation test suite. A v7.76 test fixture was also corrected: the latest upstream witness-history pin now matches the v7.75 signed history.

## Evidence limitations
The externally supplied pins and signer trust do not prove actual organizational independence, public/durable publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Every verified result retains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not a GO authorization.
