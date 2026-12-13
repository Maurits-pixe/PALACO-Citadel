# RIO VisitCard v30.0 — Constitutional Federation Integrity

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

Capture two authenticated conflicting v29.9 observations at a common
height, including original canonical signed bytes, roster digests, scope
and conflicting heights. Fixed, separately pinned federation, registry
and observer pairs must be mutually disjoint. Canonical observer order
deduplicates reversed submissions. A domain-separated digest identifies
each incident; append-only local SQLite persistence is atomic with exact
readback, idempotent retry and bounded capacity (512 incidents, 64 KiB
each). Audit requires the original observations, independently provisioned
rosters and incident digest; it re-verifies signatures and exact stored
bytes. No incident is erased or marked resolved.

Read-only reconciliation requires an existing audited incident, unchanged
federation and roster pins, a strictly later complete v29.9-verified local
registry with matching observer views, and exact inclusion of both the
head and prefix of one selected disputed observation. The registry pair
signs the incident, selection and new anchors under a separate domain.
A positive verdict is only an informational candidate, not an actual
conflict resolution, approval or authorization. The other signed view
is preserved.

Incident capture validates signed claims, not two actual valid registries.
It checks separation among the four supplied pairs, not all historical
tenant roles; full local role separation is required by v29.9 during
reconciliation. No network gossip, actual publication, organizational
independence, external incident ledger, trusted time, global consensus,
or prevention of privileged deletion. A missing externally pinned
incident is detectable when explicitly audited; no proof of completeness
of all incidents. No existing writer is changed. The 4444 Mundo/22220
Citadel design targets remain unbenchmarked. Synthetic signatures and
file-backed fixtures test the candidate. No verdict grants execution.
