# Verified Capsule → Authenticated PostgreSQL Replay Writer — CI DRAFT / HOLD

This **disposable-only integration test** connects the existing P-256 verified isolated issuer capsule checker to an authenticated, PostgreSQL `EXECUTE`-only replay writer.

A separate Node child process produces a synthetic signed capsule. The verifier checks the P-256 signature, caller-provided issuer SPKI fingerprint pin, canonical CAS fields and capsule proof before invoking the writer callback. That callback authenticates as an unprivileged database role, validates its received immutable capsule receipt fields and calls a constrained `SECURITY DEFINER record_once` procedure over a local PostgreSQL connection. The procedure maintains unique capsule SHA-256 identity and unique issuer/registry/sequence, atomically refusing duplicates or forks.

The integration checks that an accepted capsule is recorded once, an identical capsule is refused on replay, direct writer table reads/updates and owner role escalation are denied, forged issuer signatures and tampered proof digests never reach PostgreSQL, wrong issuer fingerprints and altered expected CAS requests are rejected before database use, and a separate administrator `READ ONLY` query confirms exactly the two intended synthetic records.

**Critical limitations:** the capsule verifier and SQL client run within the same test process and the authenticated DB writer can still be bypassed by any holder of its credential. PostgreSQL does **not independently verify P-256 signatures** or the issuer's temporary HMAC. The issuer key fingerprint is provided by the caller and not anchored to an externally trusted roster, and the test's administrator can modify the disposable database. The test only demonstrates control-flow ordering and database role isolation under the test harness; it is not proof of an independently enforced production trust boundary. Authentication of the data channel to an independent verifier, server-side cryptographic validation, durable externally protected signer/sequence root, key custody, independent readback and revocation remain open.

Run in disposable PostgreSQL16 CI only:

`CITADEL_EPHEMERAL_CI_ONLY=1 PGHOST=127.0.0.1 PGPORT=5432 PGDATABASE=postgres PGUSER=postgres node --test modules/samenleving-natuur/registry-pin-verified-capsule-postgres-record.test.mjs`

**No authorization: DENY / Draft / HOLD.** No merge, production rollout or PALACO MONO modification.
