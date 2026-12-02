# Independently Signed Issuer Trust Checkpoint — DRAFT / HOLD

This experimental read-only verifier requires a **separately signed governance checkpoint** before the isolated P-256 issuer capsule can enter a replay recording adapter. It checks a domain-separated governance ECDSA P-256 signature, the governance key's SPKI SHA-256 fingerprint against an **independently caller-supplied pin**, the issuer ID, the issuer signing-key fingerprint, and monotonic floors for both checkpoint sequence and key version. It also checks the previous checkpoint digest against a separately caller-supplied expected digest. A signed `revoked: true` checkpoint cannot authorize capsule recording.

Only after the governance checkpoint verifies does the module invoke the existing `inspectPinnedIsolatedCasCapsule` verifier, binding the signed issuer fingerprint to the actual capsule public key and signature. A valid capsule may then call a separate, synchronous replay-recording adapter. The module **never** grants execution or release authority.

The new offline regression suite covers legitimate signing, revoked issuers, governance signer substitution, wrong governance pin, anti-rollback floors, predecessor divergence, issuer identity mismatch, signed issuer key/capsule mismatch, forged capsule signatures, malformed signatures, accessors and added fields, and replay rejection.

Run:

`node --test modules/samenleving-natuur/registry-pin-signed-issuer-trust-checkpoint.test.mjs`

**Critical trust limitations:** the governance pin, minimum floors, checkpoint predecessor hash and signed checkpoint arrive via caller-provided input. Their authenticity, freshness and independence are *not* demonstrated. If a hostile caller can replace both the governance key and its purported pin or supply a stale floor, it can mislead this checker. No real external immutable checkpoint, separately managed governance signer, authenticated distribution, PostgreSQL-enforced checkpoint signature verification, hardened issuer key custody or independent post-commit receipt is provided. The test uses synthetic signing keys and an in-memory replay adapter; the earlier PostgreSQL pin and replay fixtures are separate, not a fully integrated production authorization path.

**GO-13: Draft/HOLD. Authorization: DENY. Trust: NOT_ESTABLISHED.** No merge, production rollout or PALACO MONO modification.
