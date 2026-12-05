# Het Atelier v7.72 — Independent Attestation Witness Checkpoint Attestation Continuity

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, remote transfer or production/public deployment is authorized.

## Verification contract
`github-attestation-witness-checkpoint-attestation-continuity.cjs` verifies an append-only, SHA-256-linked canonical register of **original v7.71 domain-separated Ed25519 checkpoint attestations**. Each entry binds its sequence/previous-entry SHA-256, unique attestation ID, exact original attestation-envelope SHA-256, attester ID/SPKI fingerprint, original v7.70 signed checkpoint ID/SHA-256, exact v7.69 witness-history SHA-256/sequence/head/floor, v7.66 attestation and earlier witness/publication/receipt anchors, signed UTC timestamp, observation count and immutable HOLD/DENY-only fields.

Each historical attestation is verified again by the v7.71 original verifier, recursively checking the v7.70 signed checkpoint, v7.69 signed-witness continuity history, v7.68 witnesses, v7.67 checkpoint and all lower-layer signed evidence. Inputs must provide exact original signed bytes and proof pins, a separately supplied nonzero SHA-256 continuity floor, latest upstream sequence/head anchors, publication digest, trusted time and spent-attestation registry.

Fail-closed checks cover duplicate or previously spent attestation IDs, reused signed envelope bytes, silent attester-key substitution, historical witness-history prefix fork or rollback, chronology reversal, exact original proof mismatch, broken predecessor or entry SHA-256, noncanonical signed history, forged GO and conflicting external latest pins.

Five regression scenarios are appended to the mandatory Atelier DRAFT validation test suite.

## Evidence limitations
The verifier checks consistency of **caller-supplied** evidence. It does not independently establish authentic organizational separation, off-site custody, trusted time, current key revocation, actual published external anchors or durable spent-attestation storage. Every accepted result remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not a GO authorization.
