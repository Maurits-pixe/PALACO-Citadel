# PALACO RIO VisitCard v28.0 — Rotated Dual-Custody Continuity

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout,
identity issuance, public-site change, incident release or elevated authority.

## Historical verifier

This stage extends the current **v27.8** rotated publication-custody
verification. It rechecks pairs of **actually signed v27.8 custody
envelopes** over a complete supplied history.

- Each historical pair requires the distinct observer A and observer B
  Ed25519 rosters and their separately domain-separated signatures.
- Both observers must agree on every common subject: anchor digest,
  publication and checkpoint history and terminal digests, succession
  lineage and roster commitments, identity, generation and mandatory HOLD.
- Every generation must have the exact expected consecutively increasing
  count. Missing, forged, duplicated or differently signed custody
  records cannot be accepted as evidence of the same view.
- The complete history is bound to an independently supplied SHA-256
  digest. The previously retained history must match an independently
  pinned digest and must be an exact prefix of the current history.
- A separately pinned minimum-generation custody pair blocks local
  rollback to an older checkpoint.
- Observer roles must have distinct names and public keys, and may not
  reuse keys or names from the caller's reserved trust roster.
- The latest historical pair must match exactly the current v27.8
  observer A and B records, and the original v27.8 cryptographic
  verification must pass in the same read-only SQLite transaction.

The module never writes to the database: `inspect` starts a
read transaction, invokes the verifier and rolls back. The in-transaction
entry point rejects calls without an active transaction. A positive
verdict is **informational only**, and `execution_permitted()` is
unconditionally false.

## Validation scope

The new regression suite isolates the v28.0 historical guard using
real Ed25519 signatures over synthetic v27.8 custody envelopes; it
mocks the upstream v27.8 verifier **only** for unit isolation.
Existing v27.8 and preceding tests remain separately mandatory.

The supplied independent history pins, retained history and signing
rosters must be trusted from outside this module. Distinct keys alone
do not establish independent operators. There is no network publication,
external gossip, durable archive, autonomous conflict discovery or
authority to lift GO-13 HOLD/DENY.
