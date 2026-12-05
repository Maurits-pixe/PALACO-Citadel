# Het Atelier v7.59 — Independent Witness Continuity Checkpoint Publication Receipts

**GO-13: DRAFT / HOLD / DENY.** The verifier is read-only. No publishing, data transfer, root activation, EDTR issuance, merge or deployment is authorized.

## Verification
`github-receipt-witness-history-checkpoint-publication-receipts.cjs` requires exactly two separately signed, canonical Ed25519 acknowledgement receipts over the **exact original v7.58 signed witness-history checkpoint bytes**. Both receipts must match the same checkpoint ID and SHA-256, full witness-history SHA-256/sequence/head, nonzero historic floor, latest upstream receipt-history anchor and caller-supplied independently pinned publication digest.

Each receipt carries unique 64-hex ID, active custodian ID, pinned Ed25519 SPKI fingerprint, declared operator/archive domain, canonical UTC timestamp and strict HOLD/DENY-only fields. Signers must have distinct keys, custodian IDs and declared operator domains and not overlap signer roles in supplied historical contexts. A caller-supplied spent receipt ID register blocks replay.

The verifier reruns the v7.58 checkpoint and its entire original upstream signature validation, including v7.57 witness history, v7.56 original observations, v7.55 checkpoint, v7.54 publication-receipt continuity and previous attestations.

Fail-closed checks cover missing/replayed receipts, mismatched digest/external pin, changed original checkpoint bytes, invalid signatures, noncanonical signed envelopes, key/operator overlap, forged GO and stale/future/pre-checkpoint acknowledgements. Five additional regressions are added to the existing mandatory Atelier DRAFT validation test file.

## Boundaries
Different declared custodians are **not** proof of independent real-world organizations or actual receipt delivery. Live revocation, secure time, durable remote storage, authentic outside publication, and trustworthy spent-ID persistence remain unproven. Every verified result is review-only and returns `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. Passing CI is not release authorization.
