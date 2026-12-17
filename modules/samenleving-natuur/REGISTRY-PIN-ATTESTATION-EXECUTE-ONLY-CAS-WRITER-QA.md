# Attestation Floor — EXECUTE-Only CAS Writer (DRAFT / HOLD)

The disposable PostgreSQL CI fixture creates a **NOLOGIN** floor-object
owner and a separate **LOGIN** writer with an ephemeral randomized
password. The writer receives only schema `USAGE` and `EXECUTE` on
one explicit `SECURITY DEFINER` stored procedure. Its `search_path`
is constrained to `pg_catalog, pg_temp` and all tables are qualified.

The procedure validates the registry and SHA-256 fingerprints, locks
the attestor floor row, and performs compare-and-swap on the pinned
predecessor sequence, hash and revision. It advances exactly one
attestation sequence and atomically records the corresponding
transition in the same PostgreSQL transaction.

Negative tests independently authenticate the writer and confirm it
cannot directly SELECT, INSERT, UPDATE, DELETE or TRUNCATE floor data,
forge audit history, create schema objects, assume the owner/admin
role, access privileged credentials or authenticate using a bad
password. The procedure separately denies same-sequence conflicting
hashes, identical replay, stale predecessors, sequence gaps and
unknown attestors. A rolled-back CAS is absent from a separate
post-transaction READ ONLY snapshot.

**Security boundary:** the PostgreSQL function validates field shapes
and CAS state, **not P-256 signatures**. It accepts a caller-supplied
attestation digest. Therefore possession of the writer credential
alone can still submit syntactically valid forged successor hashes
through the function. The JavaScript verifier-first orchestration and
this least-privilege SQL fixture remain separate proof-of-concept
components. They are **not** a single independently enforced
production boundary. An administrator can alter the disposable
PostgreSQL root, and no externally protected monotonic witness,
independent key custody, HSM or revocation policy is established.

A successful advance is always evidence-only, not an authorization:
**DENY / Draft / HOLD**. No merge, deployment, release or PALACO MONO
modification.

Run in disposable CI only with
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`:

`bash modules/samenleving-natuur/registry-pin-attestation-execute-only-cas-writer-ci.sh`
