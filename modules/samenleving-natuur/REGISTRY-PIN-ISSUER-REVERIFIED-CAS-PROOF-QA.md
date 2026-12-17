# Issuer-Side P-256 Reverification for CAS Proof — DRAFT / HOLD

This experimental module adds an **issuer-side re-verification gate** before an attestation CAS HMAC may be minted. It does not trust a statement from an upstream verifier. Instead, it evaluates the full previously established P-256 attestation, nonce/reader/challenge and committed-row evidence chain again through `inspectThenAdvanceAttestationFloor`.

The proof issuer must receive the signed attestation, claimed floor snapshot, expected floor revision **and the exact proposed CAS payload**. After independently repeating the in-process signature and floor checks, it compares all seven proposed CAS fields against the freshly derived, validated request. Only an exact match may call the injected `mintProof` capability. The resulting evidence-only proof must be 64 lowercase hexadecimal characters. The module refuses accessors, unknown input fields, altered registry and hashes, stale or skipped sequence, invalid P-256 signatures and asynchronous proof issuance.

The offline GitHub Actions job includes **19 regressions**, including an explicit time-of-check/time-of-use manipulation test: after the upstream verification, a changed signature is caught by issuer-side re-verification; the MAC is not minted and the CAS writer is not called.

`node --test modules/samenleving-natuur/registry-pin-issuer-reverified-cas-proof.test.mjs`

**Important security limitations:** this implements re-verification in JavaScript, in the same execution context as the example orchestration; this is not independently deployed issuer infrastructure, secure inter-process communication, independent key custody or hardware-backed signing. The `mintProof` callback remains injected and does not prove that the PostgreSQL-issued HMAC is tied to this re-verification. Existing PostgreSQL issuer and writer tests still require a separately enforced production boundary. A caller could bypass this module and invoke an inadequately protected issuer directly. No independent database commitment, external anti-rollback reference or revocation trust root is established.

All results retain `authorization: DENY`, `trust: NOT_ESTABLISHED`, `executionAllowed: false` and `releaseAllowed: false`. Evidence issuance is **not** release authority.

PR #63 remains **Draft/HOLD**. No merge, production rollout or PALACO MONO modification.
