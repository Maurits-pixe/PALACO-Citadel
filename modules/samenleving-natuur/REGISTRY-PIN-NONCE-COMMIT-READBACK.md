# Nonce Commit Receipt Readback — DRAFT / HOLD

This **read-only evidence correlator** checks that a signed reader
challenge, a reported nonce-consumption receipt, and a separately
supplied committed PostgreSQL row agree exactly on the security-relevant
fields. It verifies the full existing signature chain before comparing
the receipt with the challenge nonce, reader fingerprint, and
domain-separated challenge digest. It then checks the row's registry,
checkpoint sequence, floor revision, roster SHA-256, reader fingerprint,
nonce, challenge digest and transaction identifier. The caller must
pin the expected transaction identifier independently.

The verifier rejects incomplete, extra-field or accessor-bearing
receipt/readback objects, a forged challenge signature, transaction
identifier substitution, incorrect nonce, changed reader fingerprint,
wrong registry, stale checkpoint version, wrong floor revision,
roster fork, and mismatched digest.

The offline regressions contain 19 unit cases; an additional
conditional PostgreSQL test commits a synthetic record and reads it
in a fresh **READ ONLY transaction**, then demonstrates denial for
a changed committed transaction identifier and challenge digest.

**Trust limits:** this module does not issue or verify a cryptographic
database commit signature, authenticate the data source, or provide
durable external anti-rollback. Its receipt and readback are supplied
by the caller. A matching transaction ID is local correlation evidence
only, not independent durable commit attestation. The PostgreSQL
integration fixture runs as an ephemeral administrator, not an
independent operator. The original MAC issuer and EXECUTE-only writer
remain separate test components. The checked result **never** grants
authorization or a release right.

Run offline:
`node --test modules/samenleving-natuur/registry-pin-nonce-commit-readback.test.mjs`

Conditional disposable PostgreSQL integration requires
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`.

PR #63 remains **Draft/HOLD**; authorization DENY.
No merge, production rollout or PALACO MONO modification.
