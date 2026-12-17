# Atomic Floor-Reader Challenge Consumption — DRAFT / HOLD

This **disposable PostgreSQL 16 CI fixture** tests transactional
consumption of a caller-supplied challenge nonce digest. The table
uses a **global primary key on nonce SHA-256**, not a
`(registry, nonce)` composite, so reuse across registries is denied.
It binds the first accepted nonce to a registry, checkpoint sequence,
floor revision, roster SHA-256, reader fingerprint, and challenge digest.

An isolated SQL function validates the seven expected fields and
performs `INSERT ... ON CONFLICT DO NOTHING`. It returns
`CONSUMED_EVIDENCE_ONLY` only for the first successful insertion,
`DENY_NONCE_REPLAY` for repeated values, or
`DENY_INVALID_CHALLENGE` for malformed inputs. No return value
grants release or execution authority.

Regression tests check:

- Two competing PostgreSQL sessions cannot both commit the same nonce.
- Exact-request and cross-registry reuse are denied.
- A malformed nonce is denied without modifying the table.
- Transaction rollback removes the tentative consumed record.
- Retry after rollback is possible; successful retry is consumed once.
- A separate READ ONLY connection observes only the committed records.
- PUBLIC receives neither schema/table privileges nor the SQL function's
  execute privilege in this disposable schema.

**Security boundary:** `consume` assumes the request's signature,
signer trust pin, reader authentication, and checkpoint binding
were **already** independently verified. It does not call
`inspectChallengeBoundFloorReader`; this CI-only SQL fixture is
not wired into an application transaction. The database is a temporary
administrator-controlled service with no externally protected journal,
trusted signer, independently anchored monotonic floor, or tested
crash-restoration/backup guarantees. Retrying after a lost commit
acknowledgement would be denied as a replay, and any recovery protocol
must separately determine whether an earlier transaction committed.

Use only when
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`:
`bash modules/samenleving-natuur/registry-pin-floor-reader-nonce-consumption-ci.sh`

This test is integrated in the ephemeral PostgreSQL GitHub Actions job.
PR #63 remains **Draft/HOLD**; authorization DENY.
No merge, production rollout or PALACO MONO modification.
