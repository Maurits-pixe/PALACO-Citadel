# PALACO RIO VisitCard v7.7 — Dual-Custodian Transparency Checkpoints

**GO-13: DRAFT / HOLD / DENY.** No merge, issuance, production deployment,
public website changes, or key activation.

## Verification chain

- Re-run the complete v7.6 trust-root and revocation-custody verification.
- Require a fixed two-custodian roster with independently pinned Ed25519
  public keys from v7.6.
- Verify every checkpoint as an independently signed, domain-separated
  observation of the exact latest v7.6 revocation sequence, terminal
  SHA-256 head and signed revocation snapshot.
- Require identical epoch coverage from both custodians and a separate,
  contiguous previous-checkpoint hash chain for each custodian.
- Reject any missing or duplicated epoch, stale checkpoint, invalid
  signature, altered trusted state or non-monotonic observation time.
- Compare both observed trust states for every epoch and reject divergent
  states (split view).
- Require an independently pinned canonical digest of both complete
  histories, an independently pinned latest epoch and separately pinned
  terminal heads for each custody chain.
- Successful results remain informational only.

## Deliberate limitations

This design verifies two *supplied* histories of observations of one
latest revocation state. It does **not** make a public transparency
service available, establish independent third-party existence or
completeness of those histories, or establish globally unique views.
A malicious pair of custodians can collude. Historical checkpoint
snapshots with different revocation states are not supported in v7.7;
a future proof format will need independently pinned historical state
roots and cross-epoch consistency proofs.

Clock truth, separate custodial control, and trustworthy high-water pins
are externally supplied operational requirements. The verifier does not
make offline tests or synthetic keys equivalent to certified production
trust infrastructure. All seven existing release blockers remain active.
