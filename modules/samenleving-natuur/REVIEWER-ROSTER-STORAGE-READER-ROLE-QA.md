# SELECT-only Storage Reader Role — DRAFT / HOLD

This isolated PostgreSQL integration test introduces a non-login,
non-inheriting database role `citadel_storage_reader_ci_role`.
Its only explicit privileges within the disposable test schema
are schema USAGE and table SELECT. The fixture revokes PUBLIC grants
on the schema and receipt table.

In a separate PostgreSQL connection and a `BEGIN READ ONLY` transaction,
the harness uses `SET LOCAL ROLE` to read a receipt committed earlier.
It verifies the exact registry, nonce hash, reader ID, fencing epoch,
anchor hash, evidence hash, receipt hash, transaction hash, storage
version and COMMITTED status.

Negative checks assert this role is refused INSERT, UPDATE, DELETE,
TRUNCATE and CREATE TABLE operations. A rolled-back receipt must remain
absent during a subsequent reduced-role read. The test verifies the
original committed receipt remains unchanged.

**Important trust boundary:** the test performs `SET LOCAL ROLE` from
a PostgreSQL administrator-authenticated CI session. This demonstrates
database permission enforcement under an effective role, **not a
separately authenticated PostgreSQL user or independent key custody**.
The original session user retains administrative privileges, and a
privileged party could impersonate the restricted role or modify rows.
There is no isolated signing process, no independent storage service,
and no cryptographic attestation of the read operation. The existing
signed post-commit readback fixture remains separate.

Run only in disposable CI with `CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`:

`bash modules/samenleving-natuur/reviewer-roster-storage-reader-role-ci.sh`

The script creates and removes only a temporary schema and role.
CI success must be checked before claiming this test has passed.
PR #63 remains **Draft/HOLD**, authorization DENY, with no merge,
production rollout, PALACO MONO modification or live writer.
