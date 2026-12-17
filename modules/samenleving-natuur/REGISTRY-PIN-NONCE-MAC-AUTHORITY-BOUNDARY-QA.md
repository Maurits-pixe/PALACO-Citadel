# Issuer-Authorized Nonce Writer Boundary — CI DRAFT / HOLD

This fixture adds a **server-side authenticity check** before the
EXECUTE-only PostgreSQL writer can consume a challenge nonce.

Three distinct roles are created in a disposable PostgreSQL 16 database:
a NOLOGIN owner, a separately authenticated proof issuer, and a
separately authenticated nonce writer.

The key is generated in PostgreSQL and stored in an owner-controlled table.
The issuer can call a `SECURITY DEFINER` function to create a
domain-separated HMAC-SHA-256 proof over the canonical, length-delimited
registry identity, nonce digest, checkpoint sequence, floor revision,
roster SHA-256, reader fingerprint, and challenge digest. It cannot consume
nonces or read the secret table. The writer has EXECUTE only on a second
`SECURITY DEFINER` function, which **checks the HMAC before performing
its atomic unique-nonce INSERT**. The writer cannot create its own MAC,
read secrets, bypass the function with direct INSERT, alter schema,
or assume the owner role. The test verifies forged and changed-registry
MAC denial, valid first use, replay denial, and separate read-only
post-commit verification.

**Trust boundaries:** HMAC is a shared-secret authentication mechanism,
not an independent asymmetric signature, hardware attestation or
publicly verifiable proof. A trusted issuer can fabricate claims; the
issuer function does **not** itself verify the original P-256 challenge
signature, and the fixture does not connect issuer permissions to
`inspectChallengeBoundFloorReader`. The database administrator creates
and can access both authority and data in this disposable environment.
The HMAC comparison is ordinary SQL string comparison and is not
presented as a constant-time cryptographic verifier. There is no key
rotation, external root, production credential provisioning, remote
durability/anti-equivocation guarantee, or protected live deployment.

The database write demonstrates a narrow **issuer-versus-writer**
capability boundary only. It never authorizes release or execution.
The earlier JS verifier-first orchestration test and this HMAC fixture
are still separate tests, not one end-to-end production authorization
flow.

Run only with the disposable PostgreSQL CI environment:
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`.

`bash modules/samenleving-natuur/registry-pin-nonce-mac-authority-boundary-ci.sh`

PR #63 remains **Draft/HOLD**; authorization DENY.
No merge, production rollout or PALACO MONO modification.
