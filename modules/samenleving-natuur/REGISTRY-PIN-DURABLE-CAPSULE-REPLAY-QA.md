# Durable Capsule Replay Ledger — Disposable PostgreSQL CI

**DRAFT / HOLD — authorization remains DENY.**

The isolated CI test `registry-pin-durable-capsule-replay-ci.sh` exercises a PostgreSQL-backed replay ledger for the signed, pinned isolated-issuer capsule. The ledger records a caller-supplied capsule SHA-256, issuer SPKI fingerprint, registry identity, next sequence and next attestation SHA-256. Two independent uniqueness constraints protect:

1. **Global capsule identity** (`capsule_sha256` primary key): exact replay is rejected.
2. **Issuer + registry + sequence** (composite UNIQUE): a competing capsule claiming the same attestator sequence is denied as a fork.

The fixture uses an unprivileged authenticated `NOINHERIT` LOGIN writer with only `USAGE` on its schema and `EXECUTE` on a narrowly scoped `SECURITY DEFINER record_once` function. Its owner is a separate `NOLOGIN` role. SQL checks deny direct read/write, history modification, schema creation, role elevation and invalid credentials. The procedure checks input shapes and records evidence atomically; two separate writer sessions race to insert the same capsule and must produce exactly one success. The test additionally verifies rollback-and-retry and a separate independent `READ ONLY` database readback. The disposable schema and roles are removed after the test.

**Important trust and safety limits:** the SQL function does not verify the issuer's P-256 signature, the issuer fingerprint's external trust anchor, the presented HMAC or a cryptographically authenticated channel from the JavaScript verifier. A holder of the writer credential could submit fabricated well-formed capsule digests: the JavaScript verifier and this PostgreSQL ledger have **not** been joined into a single independently enforced boundary. The unique sequence key blocks conflicting uses of one sequence but does not by itself ensure contiguous or monotonic succession across different sequences; that remains the responsibility of separate floor-CAS mechanisms. PostgreSQL uniqueness and readback are transactional evidence within this one temporary database; they are not independently witnessed, immutable, or proof of production durability.

This is a non-production regression fixture only. It must not be used to claim trusted issuer key custody, durable external anti-rollback, production-grade replay protection, database commit authentication, release approval or deployment authority.

Run only on the disposable localhost PostgreSQL CI instance with `CITADEL_EPHEMERAL_CI_ONLY=1`, `PGHOST=127.0.0.1`, `PGPORT=5432`, `PGDATABASE=postgres`, and `PGUSER=postgres`:

`bash modules/samenleving-natuur/registry-pin-durable-capsule-replay-ci.sh`

**PR #63 remains Draft/HOLD. No merge, production rollout or PALACO MONO modification.**
