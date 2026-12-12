# Witnessed Key-Roster Checkpoint — DRAFT / HOLD

This **offline read-only** guard composes signed nonce-commit reconciliation
and governor-signed key-roster validation with a third, separately signed
checkpoint *claim*. The witness signs a domain-separated record containing
registry key, roster generation, roster digest, and checkpoint sequence.
The verifier compares those fields with the independently composed roster
result, checks a caller-supplied minimum sequence floor, verifies a pinned
P-256 witness key, and rejects key reuse across the witness, governor,
storage signer, and recovery-receipt signer roles.

Regression cases cover stale checkpoint sequence, altered roster hash,
wrong generation or registry, witness identity/key substitution, forged
signature, shared witness/governor key, broken underlying commit evidence,
roster rollback, absent checkpoint, accessors and symbol injection.

**Important limitation:** this is not an actually fetched, independently
durable external checkpoint. Both the checkpoint, fingerprint, and sequence
floor are supplied as input by the caller. No I/O, remote witness service,
trusted root provisioning, independent clock, or persistent anti-equivocation
ledger is present. Therefore a caller controlling the checkpoint and pins can
make mutually consistent claims. External monotonic storage, independent
key custody, and authenticated retrieval remain mandatory before trust.

Even a successful comparison always returns
`authorization: DENY`, `trust: NOT_ESTABLISHED`,
`executionAllowed: false`, `releaseAllowed: false`,
`stateChanged: false`.

Run: `node --test modules/samenleving-natuur/registry-pin-witnessed-roster-checkpoint.test.mjs`

PR #63 remains Draft/HOLD. No merge, production rollout, PALACO MONO
modification, live writer, or authorizing release.
