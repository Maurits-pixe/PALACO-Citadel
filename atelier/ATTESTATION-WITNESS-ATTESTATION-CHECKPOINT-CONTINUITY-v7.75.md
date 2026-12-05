# Het Atelier v7.75 — Independent Attestation Checkpoint Witness Continuity Register

**GO-13: DRAFT / HOLD / DENY.** This module is read-only. No merge, credential issuance, trust-root activation, synchronization, remote transfer or production/public deployment is authorized.

## Verification contract
`github-attestation-witness-attestation-checkpoint-continuity.cjs` verifies an append-only, SHA-256-linked canonical register of **original v7.74 Ed25519 witness observations**. Each record commits to its sequence/previous-entry SHA-256, observation ID, original signed v7.74 witness SHA-256, witness signer ID/SPKI fingerprint, original v7.73 signed checkpoint SHA-256, v7.72 attestation-history SHA-256/sequence/head/floor, upstream v7.70 witness and older publication/receipt anchors, original signed UTC timestamp, attestation count and immutable HOLD/DENY-only fields.

Each historical observation reruns the original v7.74 Ed25519 witness verifier, its v7.73 checkpoint over complete original v7.72 signed-attestation history, v7.71 attestations and all lower-layer signed evidence. Inputs must include exact signed original bytes, exact independently supplied upstream pins, nonzero continuity floor, latest upstream history sequence/head, publication digest, trusted time and a spent-observation registry.

Fail-closed checks cover duplicated or externally spent observation IDs, replayed signed envelopes, silent signer-key substitutions under a stable witness ID, historical attestation-prefix forks/rollback, chronology reversal, exact original proof mismatch, broken predecessor or entry SHA-256, noncanonical signed history, forged GO and conflicting external latest pins.

Five additional regression scenarios were appended to mandatory Atelier DRAFT validation. The preceding v7.74 fixture was corrected to reference the actual v7.72 attestation-history SHA-256 head/floor and v7.64 upstream witness anchor.

## Evidence boundary
All externally supplied pins, keys and replay registries remain caller-controlled inputs. These checks do **not** establish actual third-party custody, organizational independence, public/durable publication, secure time, current key revocation or durable replay tracking. Verified output remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success cannot override GO-13.
