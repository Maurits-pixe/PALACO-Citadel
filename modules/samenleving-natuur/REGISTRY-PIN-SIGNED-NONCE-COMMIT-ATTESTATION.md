# Separately Signed Nonce Commit Attestation — DRAFT / HOLD

This **read-only** module verifies a P-256/SHA-256 signature over a
strictly shaped, domain-separated commit-attestation claim. The claim
binds the registry key, nonce SHA-256, PostgreSQL transaction identifier,
SHA-256 of the nonce-consumption receipt, SHA-256 of the separately
supplied committed row, attestor identifier, and attestation sequence.

The verifier requires a caller-pinned attestor identifier, caller-pinned
SHA-256 SPKI fingerprint and a caller-pinned sequence floor. It also
runs the existing signed challenge, roster, checkpoint and nonce commit
readback verifier. A mismatched row, modified receipt, forged signature,
wrong attestor key, reused witness/reader/governor/storage key or
sequence rollback fails closed.

The module is covered by 16 regressions in the offline GitHub Actions
job, plus a conditional disposable PostgreSQL integration test that
commits a synthetic record, reads it in a separate READ ONLY transaction,
validates the signed claim, and detects tampered post-commit values:
`node --test modules/samenleving-natuur/registry-pin-signed-nonce-commit-attestation.test.mjs`

**Critical trust limits:** a valid signature attests that one private
key signed the supplied receipt and database-row hashes. It does NOT
prove that the signer read from PostgreSQL, that the transaction durably
committed, that the signing key is independently owned, or that its
attestation sequence is protected outside caller-controlled data.
No key provisioning, external timestamps, live PostgreSQL access,
revocation checking, trusted remote database read, or independently
maintained minimum sequence is implemented here. A compromised attestor
could sign fabricated records. The test signing key is synthetic.

Even with `attestationVerified: true`, the result always has
`authorization: DENY`, `trust: NOT_ESTABLISHED`,
`executionAllowed: false`, `releaseAllowed: false`, and
`stateChanged: false`.

PR #63 remains **Draft/HOLD**. No merge, production rollout,
PALACO MONO modification or release authority.
