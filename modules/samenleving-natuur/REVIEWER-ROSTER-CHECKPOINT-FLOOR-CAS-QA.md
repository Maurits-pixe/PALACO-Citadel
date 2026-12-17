# Monotonic Witnessed Roster Checkpoint Floor — DRAFT / HOLD

This **disposable PostgreSQL CI test** creates a checkpoint floor keyed by
registry, storing checkpoint sequence, roster generation, roster SHA-256
and revision. It also stores an atomic transition history. The SQL
`advance` function uses `SELECT ... FOR UPDATE` and compare-and-swap
checks so competing sessions cannot both advance the same previous
checkpoint to conflicting successors.

The test verifies that:

- Two concurrent sessions cannot both advance from the same prior
  sequence and hash; the stale writer receives `DENY_STALE_CAS`.
- Decreasing checkpoint sequence is rejected as
  `DENY_CHECKPOINT_ROLLBACK`.
- The same checkpoint sequence with a different generation or hash
  is rejected as `DENY_CHECKPOINT_FORK`.
- A successor with a lower roster generation is denied.
- The same roster generation cannot change its roster hash.
- An identical checkpoint replay is `UNCHANGED` without additional
  audit entries.
- Rolling back an advance also rolls back its transition record;
  a later retry can commit once.
- An independent PostgreSQL **READ ONLY transaction** sees the
  committed floor and audit count together.

**Trust limits:** The function accepts *synthetic, assumed-preverified*
checkpoint values. It does **not** verify witness signatures,
authenticate the remote checkpoint source, or establish an independent
trusted monotonic floor. It runs as the CI administrator on one
temporary PostgreSQL server. A privileged database user could reset
the floor, delete transition history, or substitute a different
database. Although transactions are durable within this fixture,
there is **no externally protected or independently witnessed
checkpoint** and no production writer.

Run only in disposable CI with `CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`:

`bash modules/samenleving-natuur/reviewer-roster-checkpoint-floor-cas-ci.sh`

GitHub Actions executes the test in the ephemeral PostgreSQL job.
**PR #63 remains Draft/HOLD**; production authorization DENY.
No merge, deployment, PALACO MONO change, or release authorization.
