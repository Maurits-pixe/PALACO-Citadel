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
HSM-backed signing, or external anti-rollback witness. The disposable PostgreSQL integration fixture authenticates a
SELECT-only login, reads the committed checkpoint floor, and signs
that exact returned row with a temporary CI key before verifying
it against the witness. This proves the tested ordering and binding,
**not** cryptographic attestation of the PostgreSQL backend session.
The signer key has no independently protected custody or pre-provisioned
identity; a compromised CI administrator could fabricate both claims. That production trust boundary
remains unresolved.

Run:
`node --test modules/samenleving-natuur/registry-pin-signed-checkpoint-floor-reader.test.mjs`

The 14 regression tests are included in the offline GitHub Actions job.
PR #63 stays **Draft/HOLD**. No merge, production rollout, PALACO MONO
modification, or release authorization.
