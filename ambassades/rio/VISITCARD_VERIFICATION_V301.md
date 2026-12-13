# RIO VisitCard v30.1 — Independent Incident Anchoring

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

A fixed independently pinned anchor witness pair signs the entire sorted
set of v30.0 incident digests, its count, the prior externally pinned set
and count, federation identity, registry/federation rosters and both
observer rosters. All five pairs must be mutually disjoint. The complete
local table is read in one transaction, bounded to 512 incidents of 64 KiB.
Every original observation is decoded and reverified via v30.0 incident
reconstruction, including exact canonical bytes and conflict heights.
An altered incident is rejected even if a new digest and signed set
checkpoint are supplied. Missing previously anchored records, extra
unanchored records, wrong pins and role reuse fail closed.

The prior set must be supplied from independently authenticated external
storage; set continuity is not chronological order. A missing table
is treated as empty only when the external current and prior anchors
permit it. Fixed rosters and a dedicated federation database required.
No historical roster rotation, cross-tenant operational key separation,
network publication, external anchor freshness, actual independent
operator proof, or protection if local and external anchors are jointly
rolled back. No existing writer is changed. Privileged deletion is
detected relative to authentic retained anchors, not prevented.

Reconciliation remains v30.0 read-only. Independent reconciliation
attestation and durable binding to this full incident checkpoint are
a separate subsequent phase. No incident is closed or deleted by this
verifier. The 4444 Mundo/22220 Citadel production target remains
unbenchmarked. Tests use synthetic signatures and inherited fixtures.
No positive verdict grants execution.
