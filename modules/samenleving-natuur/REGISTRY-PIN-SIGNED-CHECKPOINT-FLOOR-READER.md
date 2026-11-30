# Signed Checkpoint Floor Reader Identity — DRAFT / HOLD

This read-only module binds a P-256/SHA-256 signed **claim** about a
checkpoint floor to the existing witness-signed checkpoint, governor-
signed roster, committed nonce receipt and expected floor revision.

The signed reader claim includes the checkpoint floor fields, reader
identity, claimed PostgreSQL role and authentication mode
(`postgres-password-login`). Its public key must match a separately
caller-pinned SPKI SHA-256 fingerprint and must not reuse the witness,
governor, storage-attestor or nonce-receipt signing key.

The verifier denies wrong reader identities, incorrect database roles,
key substitutions, forged signatures, altered floor records, malformed
schema, incompatible witness checkpoint hashes, or stale checkpoint
revisions. All successful verification remains non-authorizing:
`trust: NOT_ESTABLISHED`, `authorization: DENY`,
`executionAllowed: false`, `releaseAllowed: false`,
`stateChanged: false`.

**Critical limitation:** the signed `authMode` and `databaseRole`
are claims made by a signer and do not themselves cryptographically
prove PostgreSQL authenticated that identity. The signer key and
fingerprint are not independently provisioned or trusted in this
module. The checkpoint floor is caller-supplied to this offline
verifier; there is no independent database I/O, channel binding,
HSM-backed signing, or external anti-rollback witness. The separate
disposable PostgreSQL integration fixture proves login and SELECT-only
enforcement, but it does not cryptographically join the PostgreSQL
backend session to this signing key. That production trust boundary
remains unresolved.

Run:
`node --test modules/samenleving-natuur/registry-pin-signed-checkpoint-floor-reader.test.mjs`

The 14 regression tests are included in the offline GitHub Actions job.
PR #63 stays **Draft/HOLD**. No merge, production rollout, PALACO MONO
modification, or release authorization.
