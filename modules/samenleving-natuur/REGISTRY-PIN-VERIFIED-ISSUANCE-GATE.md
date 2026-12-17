# Verified Issuance Gate — CI DRAFT / HOLD

The read-only orchestration prototype `inspectThenIssueAndConsumeChallenge`
separates three ordered stages: verify the entire existing P-256 signed
challenge and floor/witness/roster chain; request a domain-bound issuer
proof over the verified nonce, registry, sequence, revision and
fingerprints; then present that proof to a separately supplied nonce
consumer. Invalid challenge evidence **never calls either adapter**.
Missing or asynchronous adapters, invalid issued proofs, unconfirmed
commits, repeat nonces and exceptions all fail closed.

The module always returns `authorization: DENY`,
`trust: NOT_ESTABLISHED`, `stateChanged: false`,
`executionAllowed: false` and `releaseAllowed: false`,
even if it reports an evidence-consumption result.

15 negative and ordering tests run in offline GitHub Actions.

**Limits:** issuer and consumer are injected callbacks that the caller
can replace; the 64-hex proof is syntactically checked here but its MAC
is checked only in the separate PostgreSQL test fixture. This module
does not authenticate database sessions, provision externally protected
keys, enforce an issuer-side independent P-256 verifier, or guarantee a
durable external commit. Its `consumed` flag is a claimed adapter result
rather than proof of independent persisted storage. The existing MAC
issuer and SQL writer fixtures remain **separate** from this JavaScript
orchestration prototype. Treating them as one complete independent
production authorization boundary would be incorrect.

Next required gates: isolated verified issuer service, independent
key custody and trust pins, authenticated inter-service channels,
real database receipt verification, anti-equivocation and revocation.

Run:
`node --test modules/samenleving-natuur/registry-pin-verified-issuance-gate.test.mjs`

PR #63 remains Draft/HOLD. No merge, production rollout,
PALACO MONO modification or release authority.
