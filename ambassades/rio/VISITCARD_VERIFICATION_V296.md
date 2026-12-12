# RIO VisitCard v29.6 — Unified Constitutional Evidence & Governance Readiness

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

A v28.6 immutable typed evidence package contains the complete v29.5
verifier configuration, including all external anchors. A separately
pinned two-reviewer Ed25519 envelope binds exact evidence bytes, producer
and registry identities, requested Mundo and Citadel IDs and evidence-only
purpose. The complete v29.5 verifier runs inside one local transaction.
Reviewers cannot reuse any historical or current key or name from the five
witness roles, or current/revoked producer keys. The signed review is not
a grant of authority or proof of independently operated reviewers.

A uniform report distinguishes VERIFIED from QUARANTINED, always HOLD/DENY,
with explicit external blockers. Optional assess_and_record performs the
same checks and stores only negative reports in a local append-only table,
deduplicated by domain-separated report hash; capacity 512. The report
contains digests, not original evidence or keys. Failed incident storage
is a separate result and never changes denial. Read-only inspect writes
nothing. Local receipts are not externally anchored, a privileged writer
can tamper with them, and no existing writer is gated by this API.

ID ranges 1..4444 Mundo and 1..22220 Citadel are explicit design targets,
not tested capacity or authenticated tenant membership/association.
No distributed load test, tenant routing, real governance enrollment,
independent custody, external publication, raw historic package retention
or production release. The evidence and review pins must be authenticated
outside this module. Stable dedicated SQLite connection and stable reviewer
roster required. Synthetic signatures and inherited fixtures exercise
the integrated verification; no positive result authorizes execution.
