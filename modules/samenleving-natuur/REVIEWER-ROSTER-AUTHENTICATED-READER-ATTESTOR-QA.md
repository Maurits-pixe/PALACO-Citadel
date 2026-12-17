# Authenticated Reader + Detached Attestor — DRAFT / HOLD

A disposable PostgreSQL fixture now creates a **distinct LOGIN role**
with its own CI-only password, `NOSUPERUSER`, `NOCREATEDB`,
`NOCREATEROLE`, `NOREPLICATION`, `NOINHERIT` and explicit
schema `USAGE` and table `SELECT` privileges. The readback is executed
on a **new database-authenticated connection**, not through an
administrator `SET ROLE` operation.

The CI asserts `session_user` and `current_user` both identify
the restricted login. It rejects INSERT, UPDATE, DELETE, TRUNCATE,
CREATE TABLE, SET ROLE to the administrator, role privilege escalation,
and restricted catalog reads. Invalid passwords cannot log in. It also
checks the committed row remains unchanged and rolled-back receipts
cannot be read.

The authenticated reader then exports exactly one committed row through
an explicit `READ ONLY` transaction. A **separate Node.js process**
receives that row over standard input, with database connection and
password environment variables removed. It generates an ephemeral P-256
key pair, signs a domain-separated fixed-shape receipt and outputs
an attestation containing only the public key, fingerprint, claim
and signature. A third process independently verifies the signature
and checks that the signed claim exactly matches the authenticated
readback. A changed receipt value is rejected.

**Trust limitations:** the password is a test-only fixture credential.
The CI administrator creates both the role and underlying receipt data;
this is not a separately controlled database operator. The signing
key is ephemeral and generated in a test subprocess, not held in
an HSM, hardware-backed key store, or independent signer account.
The public-key fingerprint is obtained from the same local signer and
is not independently pinned. The verifier compares two local files:
it does not perform a second independently authenticated database
read. This is evidence of process separation and database permission
enforcement in an isolated test, **not a trusted production
attestation protocol or proof of durable external consensus**.

Run only against a disposable PostgreSQL 16 CI service:
`CITADEL_EPHEMERAL_CI_ONLY=1`,
`PGHOST=127.0.0.1`, `PGPORT=5432`,
`PGDATABASE=postgres`, `PGUSER=postgres`:
`bash modules/samenleving-natuur/reviewer-roster-authenticated-reader-ci.sh`

GitHub Actions enforces this test. All components remain
**Draft/HOLD**, `authorization: DENY`. No merge, PALACO MONO
modification, production credentials or deployment.
