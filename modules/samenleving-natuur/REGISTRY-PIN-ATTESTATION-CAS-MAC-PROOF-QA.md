# Attestation CAS — Issuer MAC Proof Boundary (DRAFT / HOLD)

The disposable PostgreSQL 16 CI fixture `registry-pin-attestation-cas-mac-proof-ci.sh` protects a **monotonic attestation floor CAS** with an additional, domain-separated HMAC-SHA-256 proof. The proof covers all seven transition inputs: registry, attestor fingerprint, predecessor sequence, predecessor digest, predecessor revision, next sequence and next attestation digest.

Three distinct roles are created: a NOLOGIN object owner, a separately authenticated proof issuer that can execute only `issue`, and a separately authenticated floor writer that can execute only `advance`. The secret is generated inside PostgreSQL and stored in an owner-controlled table. The writer does not have direct SELECT/UPDATE/DELETE permissions on the floor, audit transitions or secret. Both functions use `SECURITY DEFINER` with a constrained `search_path` and qualified schema object names.

The server-side `advance` function **validates the HMAC before taking the floor row lock or changing the database**. The test verifies role separation, denial of forged or changed transition proofs, one valid successor, exact replay denial, same-sequence conflicting-hash denial, and a distinct READ ONLY post-commit floor/transition count.

**Trust limits:** This is a shared-secret authentication boundary, not a P-256 attestation verifier. The issuer may mint a valid proof for arbitrary syntactically valid input: it does **not** check the underlying signed commit attestation. The JS verifier-first module and this SQL test are **not** a single independently enforced production authorization flow. The database administrator owns the temporary secret and evidence; there is no HSM, independent signer key custody, time-limited issue protocol, real production credential management, protected anti-rollback reference or externally verifiable durable commit. Plain SQL string MAC comparison is not demonstrated to be timing-safe. The signature-to-issuer channel and DB commit authenticity remain open security gates.

Run only against the disposable localhost PostgreSQL CI service with `CITADEL_EPHEMERAL_CI_ONLY=1`, `PGHOST=127.0.0.1`, `PGPORT=5432`, `PGDATABASE=postgres`, `PGUSER=postgres`:

`bash modules/samenleving-natuur/registry-pin-attestation-cas-mac-proof-ci.sh`

PR #63 remains **Draft/HOLD**. Authorization remains **DENY**. No merge, production rollout or PALACO MONO modification.
