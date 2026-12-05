# Het Atelier v7.65 — Independent Publication Witness Checkpoint Attestation

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, production/public deployment, credential issuance, trust-root activation, synchronization or remote transfer is authorized.

## Verification contract
`github-publication-witness-checkpoint-attestation.cjs` requires one independently signed, domain-separated Ed25519 attestation over the **exact original signed v7.64 checkpoint bytes**, plus a caller-supplied independent SHA-256 pin of those bytes. The verifier recursively checks the original v7.64 signature, v7.63 witness-continuity ledger, each v7.62 witness, v7.61 signed checkpoint, v7.60 receipt history, and earlier signed evidence.

The attestation binds its unique ID, attester ID, exact original checkpoint ID and SHA-256, full witness-history SHA-256/sequence/head and historic floor, upstream publication/witness/receipt-history sequence/head, publication digest, original observation count, canonical UTC timestamp and immutable HOLD/DENY-only fields. The new signer must use a distinct Ed25519 SPKI fingerprint and separately declared operator domain compared with the checkpoint signer and earlier supplied custodians. An external spent-attestation registry refuses replay.

Fail-closed controls include changed original checkpoint bytes, missing or diverging separately pinned SHA-256, invalid Ed25519 signature or SPKI pin, key/operator overlap, replay, altered signed anchor fields, forged GO, noncanonical signed envelope and stale/future/pre-checkpoint attestation time.

Five regression scenarios are appended to the existing mandatory Atelier DRAFT validation test file.

## Limitations
Trusted external pins, signing keys and replay registries remain caller-provided. A valid signature does not establish true third-party independence, actual outside custody, secure time, current key revocation, public publication or durable storage. Every verification result remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. CI success never overrides GO-13.
