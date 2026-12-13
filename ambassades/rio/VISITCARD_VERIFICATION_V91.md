# PALACO RIO VisitCard v9.1 — Full-History Publication Log & Certified Time Gate

**GO-13: DRAFT / HOLD / DENY.** No release, merge, external key activation,
production deployment, public-site change, or identity issuance.

## New verified controls

1. Revalidate v7.3–v9.0, including dual witnessed root publications and
   independent transition-time attestations.
2. Derive a deterministic Merkle root from the complete canonically encoded
   historical publication receipts. Use RFC 6962-style domain separation:
   SHA-256(0x00 || leaf) and SHA-256(0x01 || left || right).
3. Recompute the externally pinned predecessor root and verify exact
   prefix consistency before accepting the next full-history snapshot.
   Missing, replaced, reordered or truncated publications are refused.
4. Require TWO separately pinned, independently keyed Ed25519 log observers
   to sign the same tree size, Merkle head, predecessor size/head, full
   publication-history digest, time-evidence digest and GO-13 HOLD.
5. Check signed checkpoint time windows against an externally provided
   timezone-aware clock. Reject signature substitution, key reuse,
   checkpoint equivocation, stale pins or unequal witness times.
6. Deny a supplied RFC 3161 token unless a *real independent cryptographic
   verification boundary* is configured. No claim is made that v9.1
   validates a TSA certificate, token signature or time-stamp policy.

## Scope of verification

The prototype uses **complete history replay** to verify append-only
consistency. It does NOT implement a compact RFC 6962 consistency proof
or a production Certificate Transparency public service. The predecessor
leaves and SHA-256 head must come from an independently trusted,
retained source, not merely from the same potentially compromised log.

Likewise, distinct test keys do not establish physically separate
operators. Although checkpoint signatures and Merkle roots are checked,
there is no connected remote transparency log or public gossip protocol
that could establish global non-equivocation.

A signed timestamp *claim* is not a certified RFC 3161 time-stamp token.
Production-grade RFC 3161 verification still requires independently
pinned TSA trust roots, CMS signature and signed-attribute validation,
message imprint, nonce, TSA EKU and certificate-path verification,
timestamp policy, revocation checking and trusted time controls.
The verifier deliberately refuses unverified token bytes.

A positive result is informational only and never authorizes RIO
identity issuance, fork incident clearance, merge or rollout.
