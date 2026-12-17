# Pinned Isolated CAS Capsule — DRAFT / HOLD

This **read-only, fail-closed verifier** validates the capsule returned by the separate disposable Node.js issuer process. It enforces strict exact-field structures, an externally *supplied* expected issuer SPKI SHA-256 fingerprint, P-256 public-key match, a domain-separated ECDSA-SHA256 signature on the complete capsule, and byte-for-byte correspondence between all seven CAS transition fields and a separately provided expected CAS request. Unknown fields, accessors, substituted public keys, replaced issuer identity, wrong predecessor, altered HMAC, signature tampering and malformed encodings are rejected.

Only after successful signature and CAS matching can the verifier call a synchronous caller-provided `recordOnce` callback with a frozen digest binding the entire signed capsule and issuer fingerprint. An exact repeated capsule must be rejected by that callback as `DENY_REPLAY`. Asynchronous, unknown or failed recording results cannot be reported as recorded evidence.

This phase includes **17 test cases**. The tests execute a real isolated issuer child process to produce a signed capsule, verify the signature against the supplied pinned fingerprint, check tampering and exercise a single-use in-memory replay guard.

Run:

`node --test modules/samenleving-natuur/registry-pin-pinned-isolated-cas-capsule.test.mjs`

**Critical limitations:** the issuer still generates a *new ephemeral key on each launch*. This module requires a caller to pin that key fingerprint, but does **not** establish or authenticate that pin independently. If an attacker replaces both the capsule and its purported pin, the verifier cannot detect the substitution. The replay guard is caller supplied and the tests use an in-memory Set, not independent durable storage. The separately generated issuer HMAC is not accepted or checked by the PostgreSQL writer; the P-256 capsule signature authenticates claims relative only to the trusted issuer-key pin. A valid capsule is not evidence that PostgreSQL durably committed the transition.

Future requirements: independent and durable trust-pin provisioning, authenticated issuer communications, issuer identity and key rotation controls, database-backed replay protection, externally witnessed rollback floor and independently authenticated PostgreSQL commit receipts.

Every outcome retains **authorization DENY**, **trust NOT_ESTABLISHED**, `executionAllowed: false`, and `releaseAllowed: false`.

PR #63 remains **Draft/HOLD**. No merge, production rollout or PALACO MONO modification.
