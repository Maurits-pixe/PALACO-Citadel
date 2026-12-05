# Het Atelier v7.68 — Independent Attestation Continuity Checkpoint Witness

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, credential issuance, trust-root activation, synchronization, external transfer or deployment is authorized.

## Verification contract
`github-publication-attestation-continuity-checkpoint-witness.cjs` requires one independently signed, domain-separated Ed25519 witness over the **exact original signed v7.67 checkpoint bytes**, plus a caller-supplied independent SHA-256 pin of the same original checkpoint. The verifier recursively checks the original v7.67 checkpoint, complete v7.66 attestation history, each original v7.65 attestation, v7.64 checkpoint and all lower-layer signed evidence.

The witness signs a unique observation ID, witness ID, exact original v7.67 checkpoint ID/SHA-256, full original attestation-history SHA-256/sequence/head and historic floor, upstream witness/publication/receipt-history anchors, publication digest, original attestation count, canonical UTC timestamp and mandatory HOLD/DENY-only fields. A distinct active Ed25519 SPKI fingerprint and separately declared operator domain must not overlap the original checkpoint signer or earlier supplied historical signers. A caller-supplied spent-observation registry blocks replay.

Fail-closed checks cover original checkpoint byte tampering, missing/divergent independently supplied checkpoint SHA-256, invalid Ed25519 signature or SPKI pin, signer/operator overlap, replay, altered signed anchor fields, forged GO, noncanonical signed envelope and stale/future/pre-checkpoint witness time.

Five regression scenarios are appended to the mandatory Atelier DRAFT validation test suite.

## Evidence limitations
The externally supplied pins and signer trust do not prove actual off-site custody, legitimate organizational independence, public/durable publication, secure time, current key revocation or durable replay tracking. Every verified result retains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not release authorization.
