# Verified Signed Attestation → Monotonic Floor CAS — DRAFT / HOLD

This **read-only signature-first orchestration** checks the full
P-256 signed nonce commit attestation and its existing signed
challenge, checkpoint, roster and committed-row evidence chain
*before* invoking a caller-provided atomic PostgreSQL CAS function.

It compares the caller-supplied attestor floor snapshot with the
attestation's registry, independently pinned attestor SPKI fingerprint,
expected floor revision, and exact next sequence. It computes a SHA-256
digest over the canonical-shaped signed attestation envelope. Only
after verification does it pass a frozen predecessor/next-state request
to an atomic CAS adapter. A forged signature, modified commit row,
unknown attestor, revision mismatch, replay, sequence rollback or
sequence gap never reaches that adapter. A stale concurrent predecessor,
sequence fork, unexpected/async CAS result or storage exception fails
closed.

16 offline regressions and one optional isolated PostgreSQL integration
test exercise the ordering and CAS behavior. The integration uses a
synthetic signed claim, a test-only transactional PostgreSQL floor and
a separate read-only post-commit readback. Invalid signed evidence is
confirmed to cause zero database CAS calls.

**Important security limitations:** the CAS adapter and initial floor
snapshot are supplied by the caller; this is not a trusted production
database or an independently authenticated channel. The PostgreSQL
fixture uses an administrator account and synthetic keys. The SQL
function does not independently verify P-256 signatures and an
untrusted caller with direct database access could bypass this wrapper.
The fixture is neither an externally protected trust root nor an
immutable ledger. A successful adapter result is only evidence
management, not proof of independently durable commitment.

All results retain `authorization: DENY`,
`trust: NOT_ESTABLISHED`, `executionAllowed: false`,
`releaseAllowed: false`.

Offline:
`node --test modules/samenleving-natuur/registry-pin-verified-attestation-floor-advance.test.mjs`

Conditional PostgreSQL CI: set
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`.

PR #63 remains **Draft/HOLD**. No merge, production rollout,
PALACO MONO modification or release authority.
