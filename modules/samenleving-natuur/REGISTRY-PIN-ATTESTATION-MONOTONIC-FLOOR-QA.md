# Attestation Monotonic Floor — DRAFT / HOLD

This **disposable PostgreSQL 16 CI fixture** tests a per-registry,
per-attestor-fingerprint sequence floor for separately signed nonce
commit attestation evidence. The floor tracks the highest accepted
attestation sequence, its SHA-256 evidence hash and a monotonically
increasing database revision. An atomic transition table records each
successful predecessor-to-successor update.

The single PostgreSQL `advance` function uses
`SELECT ... FOR UPDATE` and compare-and-swap checks. A successor
must advance by **exactly one** from the committed predecessor
sequence and hash. Lower versions are refused, the same version
with a different evidence hash is an equivocation/fork, a skipped
version is denied, and a competing writer with a stale predecessor
cannot overwrite the winning commit. Identical replay is returned
as `UNCHANGED` without creating another transition.

The test covers two competing PostgreSQL sessions, conflicting
successor hashes, rollback, sequence gaps, an unknown registry,
unrecognized attestor fingerprints, malformed hashes, atomic
transition history and a separate read-only post-commit readback.

**Security limits:** the input attestation hash is supplied to
this SQL function; it is **not** independently checked against the
P-256 signed nonce commit attestation in the database. The test
initializes the first sequence with synthetic administrator-controlled
values, and a privileged database user can rewrite or erase the
fixture. There is no externally protected checkpoint, independent
key custody, production signature validation, cross-database witness
or trusted revocation source. The floor is transactional within one
disposable PostgreSQL instance only. Its transitions are not an
immutable or externally timestamped log.

A valid floor update is evidence management, never permission:
**authorization DENY, PR Draft/HOLD, no merge or deployment.**

Run only with the disposable PostgreSQL CI environment:
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`.

`bash modules/samenleving-natuur/registry-pin-attestation-monotonic-floor-ci.sh`
