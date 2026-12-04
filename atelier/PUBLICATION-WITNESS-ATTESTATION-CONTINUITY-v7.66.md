# Het Atelier v7.66 — Independent Publication Witness Attestation Continuity

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, credential issuance, trust-root activation, synchronization, external transfer or deployment is authorized.

## Verification contract
`github-publication-witness-attestation-continuity.cjs` verifies an append-only, SHA-256-linked canonical history of the **original v7.65 Ed25519 checkpoint attestations**. Each record binds the prior entry hash, sequence, attestation ID and exact original signed envelope SHA-256, attester ID/SPKI fingerprint, original v7.64 checkpoint ID/SHA-256, original v7.63 witness-history SHA-256/sequence/head/floor, original v7.60 publication and older witness/receipt anchors, publication digest, signed timestamp, observation count, and immutable HOLD/DENY-only fields.

Each historical attestation is independently reverified by the original v7.65 module, including the original v7.64 checkpoint, v7.63 witness history, v7.62 witnesses, and all lower-layer signed evidence. Inputs must contain original bytes and exact historical proof pins; the caller must separately supply a nonzero externally pinned continuity floor, latest witness/publication/older receipt-history sequence/head, publication digest, current trusted time and a spent-attestation registry.

Fail-closed controls include replayed or externally spent attestation IDs, repeated signed envelopes, silent signer-key substitutions under a stable attester ID, historical witness-prefix forks and rollback, chronology reversal, exact original proof mismatch, broken predecessor or entry SHA-256, noncanonical data, forged GO, and conflicting independent latest pins.

Five additional regression scenarios were added to the existing mandatory Atelier DRAFT validation test suite.

## Evidence limitations
The verifier checks consistency of caller-supplied evidence. It does not prove real organizational independence, actual third-party custody, secure time, current revocation, independently published external anchors, or durable replay tracking. Every verified outcome retains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success cannot override GO-13.
