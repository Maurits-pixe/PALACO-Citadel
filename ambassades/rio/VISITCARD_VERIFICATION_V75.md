# PALACO RIO VisitCard v7.5 — Trusted Evidence Freshness

Status: **DRAFT / HOLD / DENY** (GO-13). No merge, production rollout,
release, key enrollment, issuance, public-site change, or external activation.

## Verification chain

1. Revalidate v7.3 auditor-succession and historical notary chains against
   independently pinned sequence numbers and SHA-256 heads.
2. Revalidate v7.4 primary signed timestamps, revoked-key evidence, and
   independently pinned canonical evidence digest.
3. Require a second distinct, independently pinned Ed25519 TSA signing key.
   The secondary certificate set must match the primary set exactly in
   record kind, sequence, and evidence digest. Reject duplicates, split-view,
   forged signatures, divergence over 300 seconds, and secondary issuance
   after the primary timestamp.
4. Require a signed revocation snapshot no older than 300 seconds relative
   to an independently obtained trusted UTC clock; allow at most 60 seconds
   of future skew.
5. Require two independently pinned witness signing keys and attestations
   covering the primary/secondary timestamp bundles, revocation snapshot,
   and both checkpoint heads. Each attestation must be at least as recent
   as the revocation snapshot and no older than 300 seconds relative to the
   independent clock.
6. Verify the SHA-256 digest of the complete v7.5 evidence set against an
   independently retained custody pin.
7. Emit **VERIFIED_INFORMATIONAL_GO13_HOLD** only; never authorize execution.

## Important limits

This is a custom PALACO Ed25519 evidence contract, **not** RFC 3161 TSA
validation. Signing a claimed timestamp is NOT a guarantee that its
observation time is true. An independently supplied `trusted_now` and
out-of-band retention of trusted roots/digests are mandatory operational
conditions; the local caller cannot establish the independence of clocks,
witnesses, custodians, or signing infrastructures.

The v7.4 revocation list does not by itself guarantee the presence of all
historical revocations. Trust in that list's external completeness and
freshness remains required. Offline archived proofs must not be interpreted
as evidence that a newly compromised key is still valid. No certified
external TSA, transparency log, key revocation service or independent
operational quorum is connected at this stage.

## Security regression classes

Positive dual-signature custody; stale and future snapshots; absent or
forged secondary timestamps; TSA key reuse; late secondary timestamps;
missing/duplicated witness statements; witness-key reuse; forged witness
signatures; altered independent pin; stale/unbound attestations; never grant
production permissions.

All seven existing external release blockers remain in place.
