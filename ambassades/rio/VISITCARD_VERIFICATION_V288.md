# RIO VisitCard v28.8 — Durable Producer Registry & Revocation Journal

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

One producer/registry per SQLite journal. Genesis is an independently pinned
ACTIVE revision 1. Policy revisions advance exactly one at a time: the active
key must first be REVOKED under its own fingerprint, then a different,
never-revoked key may become ACTIVE. Revocation is permanent within the
verified journal history. Every policy change requires an independently
authenticated policy pin supplied by the caller; this is NOT a governance
signature protocol.

Each operation starts BEGIN IMMEDIATE on a dedicated connection, replays the
whole canonical hash-linked journal (including historical Ed25519 package
signatures), and checks the caller-held head before any change. Package
consumption derives exact sequence and predecessor from stored history,
refuses duplicate package hashes even after key rotation, requires full
v28.7 verification in the same database transaction, appends the signed
metadata, replays the journal and commits only on exact readback. A failure
rolls back. The producer's upstream evidence tables must reside in the same
database. No raw handoff bytes are stored; historical signatures are replayed
but historical source packages are NOT fully reverified after consumption.
Direct UPDATE/DELETE triggers are local safeguards, not tamper-proof storage.

Limits: 512 journal events, 8192 canonical bytes per event, all v28.7 limits.
The returned new head must be durably advanced by an external trusted caller.
Restoration of a database AND its old head can bypass local rollback protection;
independent publication and recovery across interrupted external head updates
remain open. Genesis initialization is explicitly caller-controlled, not an
automatic recovery operation. No claim of external archive retention,
independent operators, cross-database atomicity or production readiness.
SQLite connection, schema, callbacks and filesystem are trusted; privileged
writers can bypass local triggers. No runtime entry point is replaced.

Tests use real synthetic Ed25519 producer and historical witness signatures,
a file-backed SQLite journal, restart, separate connections, stale head,
revocation, rotation, failed replay and rollback injection. The inherited
fixture still isolates v27.8 source verification, so this is not complete
production integration. No positive result authorizes execution.
