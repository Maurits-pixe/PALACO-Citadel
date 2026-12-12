# Signed Nonce Commit Reconciliation — DRAFT / HOLD

This offline read-only inspector compares two separately signed, caller-supplied
claims: (1) the verified nonce recovery receipt, and (2) a storage attestation
claiming the receipt was COMMITTED. Both use domain-separated ECDSA P-256 /
SHA-256 signatures, independent signer key fingerprints, and exact expected
field comparisons.

The storage attestation binds registry, nonce digest, reader, fencing epoch,
anchor SHA-256, evidence SHA-256, receipt SHA-256, transaction SHA-256,
store version and the explicit `COMMITTED` status. A different nonce, receipt
hash, evidence, reader, anchor or epoch is refused. Likewise, a claimed
pending transaction, stale store version, bad transaction pin, forgery,
public-key substitution, malformed input or signature-key reuse is denied.

**Essential limitation:** the storage attestation and key pins are supplied
by the caller. Two distinct signatures alone do not demonstrate independent
key custody, an authenticated database read, atomic durability, independent
publication, reliable revocation, or that a signer inspected storage only
after a real transaction committed. A compromised caller could supply two
consistent, entirely fictitious signed claims when it controls both keys.
This module performs **no network/database I/O** and creates **no commit,
recovery or deployment capability**.

Every outcome, including `reconciled: true`, retains
`authorization: DENY`, `trust: NOT_ESTABLISHED`,
`stateChanged: false`, `executionAllowed: false` and
`releaseAllowed: false`.

Test:
`node --test modules/samenleving-natuur/registry-pin-nonce-commit-reconciliation.test.mjs`

The 14-case regression suite is integrated into GitHub Actions.
PR #63 stays Draft/HOLD. No merge, production rollout or PALACO MONO change.
