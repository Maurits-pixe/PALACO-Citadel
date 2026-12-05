# Het Atelier v7.71 — Independent Attestation Witness Checkpoint Attestation

**GO-13: DRAFT / HOLD / DENY.** This implementation performs read-only verification only. It authorizes no merge, public deployment, root activation, credential issuance, synchronization or remote transfer.

## Verification contract
`github-attestation-witness-checkpoint-attestation.cjs` requires one independently signed, domain-separated Ed25519 attestation over the **exact original signed v7.70 checkpoint bytes**, with a separately supplied SHA-256 trust anchor for those exact bytes. Every original signed v7.69 witness, v7.68 witness checkpoint, v7.67 attestation-history checkpoint and earlier signature/provenance chain is reverified by the underlying verifiers.

Signed fields include unique attestation ID, attester ID, exact v7.70 checkpoint ID and SHA-256, full witness-continuity-history SHA-256/sequence/head and historical floor, v7.66 attestation-history head, earlier witness/publication/receipt-history heads, publication digest, witness observation count, canonical UTC timestamp and strict HOLD/DENY-only fields. Trust requires a distinct active Ed25519 SPKI fingerprint and declared operator domain compared with the checkpoint signer and earlier supplied custodians. External spent-attestation IDs block replay.

Fail-closed checks cover changed checkpoint bytes, missing or different independent checkpoint pin, forged Ed25519 signatures, changed signed historical anchor, reused observation/attestation ID, overlapping signers, noncanonical signed envelope, forged GO, stale/future/pre-checkpoint time and upstream history/provenance failures.

Five security regression tests are appended to the mandatory Atelier DRAFT validation suite.

## Evidence limitations
The evidence and trust pins are caller-provided. Distinct declared keys/domains do not establish actual organizational independence, public/durable publication, secure time, current key revocation, actual third-party custody or durable replay tracking. Verified output remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success is not a GO authorization.
