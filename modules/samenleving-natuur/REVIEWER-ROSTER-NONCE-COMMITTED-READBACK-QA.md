# Committed Nonce Receipt Readback — DRAFT / HOLD

This isolated PostgreSQL regression checks that a receipt which claims
`COMMITTED` is **actually visible through a second database session**
after the first session commits. The second connection performs its
inspection in an explicit `BEGIN READ ONLY` transaction. The test also
asserts PostgreSQL rejects an INSERT inside this transaction.

Checks include: missing records, conflicting evidence SHA-256, conflicting
transaction SHA-256, a stale store-version requirement, and receipts
that were inserted speculatively but rolled back before commit.
Only the first committed receipt may remain visible; refused, missing
and rolled-back records must not count as successful receipt evidence.

The initial commit acknowledgement is intentionally ignored to model
a lost application ACK. This is **not** a real network fault or a
multi-node failover exercise. The READ ONLY session and writing session
are separate connections to the **same disposable PostgreSQL server**,
using the same CI credentials. There is no independent trusted reader,
independent signer, remote attestation, durable external witness,
fresh key revocation or replication consensus. The fixture models a
database-readback trust prerequisite but **does not connect** the signed
reconciliation module to a real authenticated storage-reader service.
A malicious database superuser could modify the temporary schema.

Run only with `CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`, `PGDATABASE=postgres`:
`bash modules/samenleving-natuur/reviewer-roster-nonce-committed-readback-ci.sh`

GitHub Actions runs the test in its ephemeral PostgreSQL job.
PR #63 remains Draft/HOLD. No merge, production execution,
PALACO MONO modification or release authorization.
