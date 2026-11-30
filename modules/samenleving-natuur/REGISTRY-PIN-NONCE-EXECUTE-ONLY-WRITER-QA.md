# Authenticated EXECUTE-Only Nonce Writer — DRAFT / HOLD

This **disposable PostgreSQL 16 CI fixture** tests a narrow database
security boundary for challenge nonce consumption. It creates two
separate roles: a NOLOGIN object owner and a password-authenticated
LOGIN writer. The writer has only schema USAGE plus EXECUTE permission
on one bounded `SECURITY DEFINER` function.

The table holding consumed challenge nonces is owned by the NOLOGIN
role and is not directly readable or writable by the LOGIN writer.
The function uses a **fixed `search_path = pg_catalog, pg_temp`**,
fully qualified table references, explicit input validation and
`INSERT ... ON CONFLICT DO NOTHING` under a global nonce primary key.

The function returns a JSONB evidence-only receipt for the first
successful insertion, including the nonce, reader fingerprint,
challenge digest and PostgreSQL transaction identifier. An exact
replay or cross-registry reuse is rejected without a new row.
Malformed inputs are rejected.

The fixture verifies the real PostgreSQL `session_user` and
`current_user` against the dedicated writer login and checks
refusal of direct SELECT/INSERT/UPDATE/DELETE/TRUNCATE, DDL, role
escalation, privileged catalog access and wrong-password login.
A caller transaction that rolls back does not persist a nonce.
A separate **READ ONLY PostgreSQL session after commit** checks
the stored receipt fields and transaction IDs.

## Security limitations

The transaction ID is evidence to correlate a locally committed row
with its database transaction, **not an independent cryptographic
commit signature** or durable remote consensus proof. The function
does **not** validate signatures or bind a database backend session to
the signer key. It assumes that upstream verification has passed.
A caller holding the writer password can still submit syntactically
valid fabricated values to the function, bypassing upstream
verification. CI runs as a disposable database administrator and
creates all roles, credentials and evidence; it does not provision
production credentials or independent database authority.

A separate JavaScript verifier-first wrapper is exercised in other CI
tests, but **the two components are not a single trusted, enforced
production transaction boundary**. Binding signature validation,
independently protected signing keys, authenticated least-privilege
operation and an external anti-rollback reference remains open.

Run in disposable CI only with
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`:
`bash modules/samenleving-natuur/registry-pin-nonce-execute-only-writer-ci.sh`

This test is integrated into the ephemeral PostgreSQL GitHub Actions
job. PR #63 remains **Draft/HOLD**, authorization DENY. No merge,
deployment, PALACO MONO modification or release authority.
