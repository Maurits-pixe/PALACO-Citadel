# Challenge-Bound Checkpoint Floor Reader — DRAFT / HOLD

This offline verifier composes the signed checkpoint-floor reader verifier
with a separate domain-separated P-256/SHA-256 **challenge response claim**.
The challenge binds a caller-pinned nonce SHA-256, registry identity,
checkpoint-floor revision and roster hash, reader ID, database role and
reader attestation key fingerprint. A valid response to a different
request nonce is refused. The challenge signer fingerprint is separately
pinned by the caller; its signature is verified before the underlying
signed-floor evidence is accepted.

The negative regressions cover nonce substitution, cross-request replay,
key substitution, forged signatures, changed registry, revision, roster
hash, reader ID, PostgreSQL role, reader signing key, invalid underlying
witness evidence, malformed fields and accessors.

**Important limitations:** neither the nonce nor its consumption is
persisted in this module. A repeated response to the same nonce remains
cryptographically valid until an external atomic nonce register refuses
reuse. This verifier does not issue a nonce, authenticate a PostgreSQL
backend session, anchor its trust pins externally, protect a signer key,
provide trusted timestamps, or validate revocation freshness. The signed
challenge establishes claim consistency, **not a unique committed
database read or authorization**.

Every result returns `authorization: DENY`, `trust: NOT_ESTABLISHED`,
`stateChanged: false`, `executionAllowed: false`, and
`releaseAllowed: false`, even when `challengeMatched: true`.

Test:
`node --test modules/samenleving-natuur/registry-pin-floor-reader-challenge.test.mjs`

The test-only module is linked in the offline GitHub Actions job.
PR #63 remains Draft/HOLD, with no merge, production rollout,
PALACO MONO mutation or release authorization.
