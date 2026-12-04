# Het Atelier v7.62 — Independent Publication Continuity Checkpoint Witness

**GO-13: DRAFT / HOLD / DENY.** This implementation is read-only. No merge, credential issuance, trust-root activation, synchronization, remote transfer or public deployment.

## Scope
`github-receipt-witness-publication-continuity-checkpoint-witness.cjs` requires one independently signed, domain-separated Ed25519 witness over the **exact original signed v7.61 checkpoint bytes**, plus a caller-supplied separately pinned SHA-256 of those same bytes. It re-verifies the original v7.61 checkpoint and entire v7.60/v7.59/v7.58 and earlier signed evidence chain.

The signed witness binds unique observation ID, v7.61 checkpoint ID/SHA-256, full publication history SHA-256/sequence/head and historic floor, upstream witness and receipt history sequence/head, publication digest, receipt count, canonical UTC timestamp and mandatory HOLD/DENY-only fields. Caller supplies the independent checkpoint digest, signer trust and previously spent observation IDs. The witness signer must have a distinct Ed25519 SPKI fingerprint and declared operator domain compared with the checkpoint signer and earlier supplied custodians.

Fail-closed checks cover missing or diverging external checkpoint pin, original checkpoint mutation, forged signed witness fields/GO, replay, noncanonical signed envelope, invalid Ed25519 signature or SPKI pin, historical key/operator overlap, stale/future/pre-checkpoint time and conflicting evidence anchors.

Five regression scenarios are appended to the mandatory Atelier DRAFT test suite.

## Limitations
Caller-provided pins and signer trust do not independently establish off-site custody, legitimate organizational separation, trusted time, current key revocation, actual external publication or durable replay storage. All verified output stays `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. A successful CI run is not release authorization.
