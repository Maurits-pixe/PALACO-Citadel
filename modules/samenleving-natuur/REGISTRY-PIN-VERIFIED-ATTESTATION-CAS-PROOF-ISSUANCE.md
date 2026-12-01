# Verified Attestation CAS MAC Issuance — DRAFT / HOLD

This **read-only, fail-closed orchestration prototype** builds on
`inspectThenAdvanceAttestationFloor`: the existing P-256 attestation,
signed nonce/reader/challenge evidence and monotonic floor predecessor
must all verify **before** an issuer capability is invoked.

The issuer adapter receives the frozen registry, attestor fingerprint,
predecessor sequence/hash/revision and new sequence/attestation digest.
Only a syntactically valid 64-lowercase-hex proof is passed to the
separate CAS-writer adapter. Neither the proof issuer nor CAS writer
is invoked for a forged P-256 signature, changed PostgreSQL record,
incorrect signer pin or stale floor snapshot. Rejected proof, rejected
CAS, concurrency conflict, exact replay, async callback or thrown
adapter errors fail closed.

The module is covered by **17 offline tests** in the GitHub Actions
browser QA job:

`node --test modules/samenleving-natuur/registry-pin-verified-attestation-cas-proof-issuance.test.mjs`

**Critical trust limitations:** this is NOT issuer-side P-256 validation
in PostgreSQL. The issuer and writer are supplied functions, and the
module cannot attest that they run as independently authenticated
roles or over an authenticated channel. The earlier PostgreSQL
HMAC proof fixture verifies server-side MAC before storage but its
issuer can mint a proof for arbitrary syntactically valid claims.
That fixture and this JS verifier-first module remain separate
experimental components, not a fully enforced production end-to-end
pipeline. The `evidenceAdvanced` output reflects the adapter's
claimed result, not an independently witnessed database commit.

Externally trusted key custody, issuer-side re-verification of P-256,
authenticated services, independently pinned rollback floor,
post-commit readback, revocation and release authorization remain
unproven. All outcomes preserve `authorization: DENY`,
`trust: NOT_ESTABLISHED`, `stateChanged: false`,
`executionAllowed: false` and `releaseAllowed: false`.

PR #63 remains **Draft/HOLD**. No merge, production rollout or
PALACO MONO modification.
