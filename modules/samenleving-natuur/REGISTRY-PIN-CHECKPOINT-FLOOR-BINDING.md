# Witness-to-Committed-Floor Binding — DRAFT / HOLD

This read-only verification layer compares a fully checked witness-signed
roster checkpoint and underlying signed nonce receipt against an
explicit checkpoint floor readback.

The floor record has registry key, checkpoint sequence, roster generation,
roster SHA-256 and revision. It is rejected if the revision differs from
the caller-pinned expected revision, if the sequence violates the
caller-pinned minimum, if the witness is ahead of the committed floor,
if the witness is stale relative to a newer committed floor, or if
roster identity, generation or hash diverge. The witness signature,
governor-signed roster, active attestor key, and signed nonce receipt
must also pass their existing read-only verifiers.

There are thirteen offline security tests for the comparison. An
additional conditional PostgreSQL integration test commits a fixture
floor, opens a **separate PostgreSQL READ ONLY session** to obtain the
row, compares it to the signed witness, and tests conflicting and newer
committed floor rows. GitHub Actions runs offline tests and the
conditional integration test in separate jobs.

**Critical limitations:** the readback is not authenticated by a
production read-only service. The PostgreSQL integration test uses a disposable administrator to create
synthetic prevalidated witness evidence and a separate, authenticated
nonprivileged PostgreSQL LOGIN for every floor readback. The reader is
restricted to schema USAGE and table SELECT; CI denies INSERT, UPDATE,
DELETE, TRUNCATE, CREATE TABLE, privilege escalation, and invalid
credentials. Both sessions still connect to the same disposable server. The library itself accepts caller-supplied
readback data; it has no trusted database connector. The minimum
version, floor revision and cryptographic key pins must be protected
externally from caller tampering. No independent external witness
fetch, immutable anti-equivocation log or trusted revocation oracle
is implemented.

A matching floor is evidence of consistency, **never permission**.
Every result remains `authorization: DENY`,
`trust: NOT_ESTABLISHED`, `executionAllowed: false`,
`releaseAllowed: false`, `stateChanged: false`.

Offline:
`node --test modules/samenleving-natuur/registry-pin-checkpoint-floor-binding.test.mjs`

Disposable PostgreSQL integration additionally requires
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`.

PR #63 remains **Draft/HOLD**. No merge, production rollout,
PALACO MONO modification or release authorization.
