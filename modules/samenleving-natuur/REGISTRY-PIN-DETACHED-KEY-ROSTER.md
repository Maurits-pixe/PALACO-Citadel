# Detached Attestor Key Roster — DRAFT / HOLD

This offline verifier checks a **governor-signed P-256 / SHA-256 roster**
describing which detached storage attestor public key is currently active.
The governor's SPKI SHA-256 fingerprint is pinned by the caller.

Each canonical roster claim binds the registry, generation, previous
roster digest, active attestor identity, active SPKI fingerprint, and an
ordered list of revoked fingerprints. Domain-separated hashing derives
a roster digest, and an ECDSA signature protects the claim's contents.

Verification denies stale generations, mismatched predecessor hashes,
missing previously revoked fingerprints, duplicate or noncanonical
revocation entries, an active signer that is revoked, governor key
substitution, forged signatures, and malformed caller-controlled
objects. The roster does not silently recover from missing history.

## Critical trust limitations

This module **does not manage, issue, rotate, protect or revoke
cryptographic keys in a secure key store**. It only inspects a
caller-supplied signed claim. The signing governor key and prior
roster digest must be independently and durably anchored outside
the caller's control, and revocation freshness must be externally
verified. A malicious actor with a compromised governor key may
produce a valid but untrustworthy roster. A one-step previous-hash
comparison does not replace complete verified lineage or protection
against equivocation across readers.

The module is read-only and does not change PostgreSQL, any
permission grants, signer credentials or attestor settings. Even
`rosterValid: true` returns `trust: NOT_ESTABLISHED`,
`authorization: DENY`, `executionAllowed: false`,
`stateChanged: false` and `releaseAllowed: false`.

Run: `node --test modules/samenleving-natuur/registry-pin-detached-key-roster.test.mjs`

The 14 regression tests are wired into the existing GitHub Actions
offline-browser QA job. This remains PR #63 **Draft/HOLD**.
No merge, production rollout, PALACO MONO modification, or real key rotation.
