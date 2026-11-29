# Roster-Bound Nonce Commit Inspection — DRAFT / HOLD

This read-only verifier composes two existing controls:
`inspectDetachedKeyRoster`, verifying the governor-signed, pinned
active-attestor roster and monotonic predecessor hash, and
`inspectNonceCommitReconciliation`, checking the signed recovery
receipt against the separately signed COMMITTED storage claim.

Only the **active signer ID and SPKI SHA-256 fingerprint** in the
verified roster can match the expected signer of the signed storage
claim. A stale generation, mismatched roster predecessor,
revocation-history rollback, invalid governor signature, different
storage key, mismatched registry, forged storage signature, or
conflicting receipt data fails closed.

An accepted composition still returns `verified: true` with
`trust: NOT_ESTABLISHED`, `authorization: DENY`,
`executionAllowed: false`, `releaseAllowed: false` and
`stateChanged: false`.

**Trust limitations:** the governor root pin, roster generation,
predecessor digest and prior revocations are supplied by the caller,
not independently anchored. A valid signed roster is not evidence
of independently protected key custody or fresh revocation.
The database COMMITTED claim is likewise caller-supplied;
this module performs no database I/O and cannot establish that a
transaction actually committed. A malicious actor with authority
over both keys or the caller-supplied trust pins can forge consistent
claims. Full verified roster lineage and independent checkpoint
anti-equivocation remain unresolved.

CI:
`node --test modules/samenleving-natuur/registry-pin-roster-bound-nonce-commit.test.mjs`

PR #63 remains Draft/HOLD; no merge, production rollout,
PALACO MONO mutation or release authorization.
