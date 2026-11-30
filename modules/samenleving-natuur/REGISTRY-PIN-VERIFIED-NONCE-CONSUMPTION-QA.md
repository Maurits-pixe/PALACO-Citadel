# Verified Challenge → Atomic Nonce Consumption — DRAFT / HOLD

This experimental read-only trust-evaluation + disposable storage test
uses `inspectThenConsumeFloorReaderNonce(input, consume)` to enforce
an explicit ordering:

1. Verify the signed challenge against the expected nonce, roster,
   signed reader identity, floor readback and witness chain.
2. Reject invalid or conflicting evidence **before calling any nonce
   storage function**.
3. Build a strictly bounded, frozen consumption request with registry,
   nonce digest, checkpoint version, floor revision, roster fingerprint,
   reader fingerprint and a domain-separated digest of the challenge.
4. Call a synchronous caller-provided consumption function once.
5. Report `consumed: true` **only** on the exact value
   `CONSUMED_EVIDENCE_ONLY`; replay, errors, rejected/unknown outcomes,
   and asynchronous results fail closed.

A synthetic PostgreSQL CI integration verifies insertion behind a
unique nonce primary key, first-use acceptance, repeated-use denial and
the absence of database writes for a rejected signature. Separate
existing database tests cover competing sessions, cross-registry reuse
and rollback. The two test components **do not** constitute a production
transaction architecture.

## Security limitations

The consumer is a **caller-provided function**, not an independently
authenticated, trusted storage service. The standalone PostgreSQL test
connects as a disposable administrator; it does not demonstrate
least-privilege storage-writer privileges, a stored procedure that
verifies the cryptography in the same database transaction, externally
protected key pins, crash-safe remote receipts, or a separately trusted
nonce ledger. Malicious callers could bypass this wrapper. A reported
consumption outcome alone cannot prove durable external commitment.

No result authorizes execution or release. All outputs retain
`authorization: DENY`, `trust: NOT_ESTABLISHED`,
`executionAllowed: false`, and `releaseAllowed: false`.

Offline:
`node --test modules/samenleving-natuur/registry-pin-verified-nonce-consumption.test.mjs`

With disposable local PostgreSQL:
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`.

PR #63 remains **Draft/HOLD**. No merge, production rollout,
PALACO MONO modification or authorization.
