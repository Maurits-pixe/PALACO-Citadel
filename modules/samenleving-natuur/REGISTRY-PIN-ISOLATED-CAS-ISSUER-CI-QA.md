# Isolated CAS Issuer Process — CI DRAFT / HOLD

This experimental issuer is a **separate Node.js child process**. It accepts a single size-bounded JSON request over standard input, checks the explicit protocol schema and local disposable-CI environment gates, then **independently re-verifies** the full P-256 signed nonce commit attestation, challenge and exact monotonic CAS successor payload before minting any proof.

The child creates a fresh random 256-bit HMAC key and an ephemeral P-256 signature key pair within its own process. Neither private key nor HMAC key is returned. The HMAC binds the canonical seven CAS transition fields with the domain `PALACO-CITADEL-ISOLATED-CAS-ISSUER-CI-V1`. The process returns an evidence-only capsule including the CAS fields, HMAC proof, signing-key fingerprint, and a P-256 signature over the capsule. The verifier may independently check the signature against the returned public JWK. Tests verify malformed requests, wrong protocol/environment, key separation across process restarts, invalid signed evidence, altered CAS digest, stale floor and tampering with the signed capsule.

Run the suite:

`node --test modules/samenleving-natuur/registry-pin-isolated-cas-issuer-ci.test.mjs`

**Trust limits:** process separation is not an operating-system security sandbox or an independently administered remote issuer. This process is launched by the test and receives caller-supplied attestation data, floor snapshot and attestor key pins. Its fresh per-launch signing key is *not* rooted in any independently trusted public-key registry; an attacker capable of replacing both public key and signature could forge an apparently valid capsule. The per-launch HMAC key is not shared with PostgreSQL; therefore **the database CAS writer cannot verify this HMAC**. This implementation intentionally does not claim that the child-process proof is accepted by the previously implemented PostgreSQL MAC writer. No production service, remote authenticated channel, HSM, durable trust root, independent floor readback, trusted revocation or real release permission is introduced.

The `CITADEL_EPHEMERAL_CI_ONLY=1` and `CITADEL_ISOLATED_ISSUER_CI_ONLY=1` flags are testing safeguards, not a security sandbox. No release, merge, production rollout or PALACO MONO modification.

**PR #63: Draft/HOLD. Authorization: DENY. Trust: NOT_ESTABLISHED.**
