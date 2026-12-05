# Het Atelier v7.49 — Independent Receipt Ledger Checkpoint

**GO-13: DRAFT / HOLD / DENY.** No release, merge, EDTR issuance, root activation, synchronization or public deployment.

## Scope

`github-receipt-ledger-checkpoint.cjs` verifies one domain-separated Ed25519 checkpoint over **exact canonical bytes** of the complete v7.48 publication receipt continuity ledger. The verifier re-runs every original v7.47 dual-receipt signature verification, the v7.46 checkpoint signature, v7.45 witness continuity and all upstream attestation checks before accepting a read-only review result.

Signed binding includes: SHA-256 of exact ledger bytes, latest ledger sequence and terminal entry SHA-256, nonzero historical sequence/head floor, exact current history head and sequence, publication digest, receipt count, unique checkpoint ID, signer identity, canonical signed timestamp and strict HOLD/DENY-only fields. Separately supplied exact latest external ledger pin prevents silent rollback and split-view. It rejects malformed or noncanonical signed evidence, incorrect SPKI, invalid signature, replayed checkpoint ID, key/operator overlap with historical custodians, altered original evidence, forked history and unauthorized GO.

Five added regression scenarios run in the existing mandatory Atelier DRAFT test suite.

## Limits

Actual independence, live revocation, secure time, off-site custody, and genuine third-party publication remain unproven by cryptographic tests. Caller-supplied external pins must be verified outside this code; no evidence here creates authorization.
