# Het Atelier v7.50 — Independent Receipt Ledger Checkpoint Witness

**GO-13: DRAFT / HOLD / DENY.** No merge, credential issuance, root activation, synchronization, actual publication, external transfer or deployment.

## Scope

`github-receipt-ledger-checkpoint-witness.cjs` verifies one domain-separated Ed25519 witness signature over the **exact original signed v7.49 ledger checkpoint envelope**, with cryptographic binding to the v7.48 ledger bytes, terminal sequence/head and minimum historical floor, v7.45 history pin, publication digest, receipt count and unique observation ID.

The witness verifier reruns the original v7.49 checkpoint verification. In turn, the checkpoint verifier checks all original v7.47 dual-signed publication receipts, v7.46 checkpoint and full underlying v7.45 witness attestations. Every separate trust root and pin remains caller-provided.

## Fail-closed checks

- Original signed checkpoint-byte integrity and distinct Ed25519 witness signature
- Unique witness observation ID, external spent-ID registry, canonical envelope and time freshness
- Checkpoint/ledger/hash/sequence/floor/history/publication-digest exact binding
- Separation from checkpoint signer, historical receipt custodians and historical attestation signers by SPKI fingerprint and declared operator domain
- Unchanged HOLD / DENY / no-release result
- Five additional positive/negative security regressions in the existing mandatory Atelier DRAFT test file

## Operational limitations

Signature validity and declared role separation **do not** prove organizational independence, public anchor availability, live revocation, secure time, off-site custody or authority. Any human release request stays outside the verifier and is denied under GO-13.
