# RIO VisitCard v28.9 — Independent Producer Journal Checkpoints

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

The candidate verifies an immutable canonical checkpoint envelope signed by
two distinct Ed25519 witness keys under a new domain. The caller provisions
the exact checkpoint digest, expected count, minimum count and witness
roster digest independently. The checkpoint binds producer and registry
identities, journal count/head, package sequence and last package digest,
current policy digest, revoked-key set digest and consumed-package set
digest. Witness keys cannot reuse any producer key represented in the
current verified journal, including revoked keys.

Full v28.8 journal replay remains mandatory. A local journal shorter than
the externally expected count is refused as rollback. An equal-length
journal must match the complete signed checkpoint. If the local journal
is ahead, replay and authenticate the exact historical prefix: a valid
prefix returns a negative informational recovery-required status, never
a positive acceptance or new trusted anchor. A fork or malformed suffix
is refused. No write, external publication or recovery is performed.
The result is a read-only observation in one SQLite transaction, not a
write gate for the existing v28.8 API.

Limits: 8192 checkpoint bytes, 512 events, exactly two witness keys.
The checkpoint authenticates metadata and historical package signatures,
not the underlying raw packages or actual external retention. External
pin freshness, authenticated pin transport, independent witness operators,
policy governance signatures and rollback of both the database and
external trust store remain outside the guarantee. The caller must supply
stable witness keys and a dedicated trusted SQLite connection. No runtime
entry point is replaced. No positive result authorizes execution.

Tests use synthetic real Ed25519 signatures, file-backed journals, old
database backup, local unpublished suffix, false signed claims, witness
key reuse, canonical bytes and transaction isolation. The inherited
fixture isolates v27.8 source verification. No external publication has
been configured or tested.
