# Verified Governance CAS MAC Issuance — DRAFT / HOLD

This experimental, **in-process orchestration** adds a fail-closed proof issuance gate after the existing P-256 governance-checkpoint and isolated issuer-capsule signature verification. It requires the replay-recording adapter to return an explicit, synchronous `RECORDED_EVIDENCE_ONLY` before invoking a separately supplied MAC issuer callback.

The issuer callback receives only a frozen, bounded transition with the issuer ID, pinned governance fingerprint, predecessor checkpoint sequence/digest, next sequence/digest, issuer fingerprint, key version, revocation status and the verified capsule digest. The upstream module validates signed governance evidence, signer-key pin, certificate revocation claim, checkpoint floor, predecessor hash, signed issuer capsule and exact CAS request. Incorrect signatures, replay, fork/rollback, mismatching signer pins, altered issuer proof, failed or asynchronous recording, invalid MAC result, and callback exceptions cannot produce a successful proof-issuance result. The test deliberately mutates caller-owned input during the record callback and verifies that the issued transition still uses the immutable verified snapshot.

Run:

`node --test modules/samenleving-natuur/registry-pin-verified-governance-cas-mac-issuance.test.mjs`

**Critical limitations:** This module is **not** an independent proof-issuer process. It depends on the caller-supplied synchronous recorder and `issueMac` capability; their identities and permissions are not authenticated by this module. The issuer callback does **not** independently reverify the original governance P-256 signature. The PostgreSQL HMAC issuer fixture still checks only the syntactic transition and remains callable by its own privileged issuer role without this JavaScript verifier. The module does not enforce the trust or replay floor inside PostgreSQL, cannot prove the integrity of a remote channel, and does not provide external key custody or independent post-commit attestation. Additionally, an issuer failure after successful replay recording does not automatically undo the previously recorded evidence; production requires one atomic protocol or an explicit recoverable issuance state.

This is a non-production regression boundary, not a fully authenticated end-to-end issuance pipeline. Every result remains `authorization: DENY`, `trust: NOT_ESTABLISHED`, `executionAllowed: false`, and `releaseAllowed: false`.

**PR #63: Draft/HOLD. GO-13 HOLD. No merge, production rollout or PALACO MONO modification.**
