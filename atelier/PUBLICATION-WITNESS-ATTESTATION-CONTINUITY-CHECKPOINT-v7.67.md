# Het Atelier v7.67 — Independent Publication Attestation Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, production/public deployment, credential issuance, root activation, synchronization or remote transfer is authorized.

## Verification contract
`github-publication-witness-attestation-continuity-checkpoint.cjs` requires one independently signed, domain-separated Ed25519 checkpoint over the **exact original canonical bytes** of the complete v7.66 publication witness attestation continuity history. It recursively re-verifies the original v7.65 attestation envelopes, v7.64 checkpoint, v7.63 witness history and every earlier Ed25519 proof.

The checkpoint signs a unique checkpoint ID, signer ID, original attestation history SHA-256, sequence/head, a nonzero historical sequence/head floor, v7.63 witness-history sequence/head, original v7.60 publication-history sequence/head, older v7.57 witness/receipt anchors, publication digest, original attestation count, canonical UTC timestamp and strict HOLD/DENY-only fields. A separate caller-supplied latest v7.66 sequence/head pin must match after full original-evidence revalidation.

The verifier rejects original evidence modification, checkpoint replay, historical rollback or fork, divergent independent minimum or latest pins, forged GO, invalid Ed25519 signature or pinned SPKI, key or declared operator-domain overlap with original supplied custodians and attesters, noncanonical signed envelope and stale/future time.

Five regression scenarios were added to the existing mandatory Atelier DRAFT test suite.

## Evidence limitations
This verifier checks consistency of caller-supplied signed evidence and pins; it does not prove organizational independence, actual durable off-site publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Every verified outcome retains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. GitHub CI success never overrides GO-13.
