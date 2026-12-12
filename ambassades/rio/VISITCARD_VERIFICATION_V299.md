# RIO VisitCard v29.9 — Independent Registry Checkpoints & Split-View Detection

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

Two separately pinned observer pairs sign canonical checkpoints under a
dedicated domain. Each binds federation identity, exact registry height
and head, trusted historical prefix height and head, federation and registry
rosters, and its own observer roster. Both observations are authenticated
before comparing them. Different hashes at a common height (including
cross-comparison of head and prefix heights) are classified as an
authenticated split view. Different heights alone are not equivocation;
unsynchronized views are denied without that classification. Matching
views must match the external local anchors exactly and pass the complete
v29.8 replay and local readiness verification inside one read transaction.

Four observer public keys and identities must be distinct from each other
and from all current/historical local roles and producer key fingerprints.
The classification proves conflicting signed claims, not necessarily
that two actual valid registries exist. No network gossip, durable incident
record, consensus, automatic reconciliation, proof of global absence of
forks, or independently operated witnesses is established. Matching stale
or colluding observations cannot establish freshness. External roster and
observation pins must be independently authenticated. Stable caller
rosters and dedicated trusted SQLite connection required. Existing writers
are unchanged. 8192 bytes per observation; registry bounds unchanged.
Tests use synthetic genuine signatures and inherited file-backed fixtures.
No positive verdict grants execution.
