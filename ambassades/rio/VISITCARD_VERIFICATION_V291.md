# RIO VisitCard v29.1 — Independent Publication History & External Anchor Continuity

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

Verify the entire local v29.0 publication receipt table against an immutable
tuple of canonical signed v28.9 checkpoints. Require an external genesis
checkpoint pin at journal count 1, exact receipt count, complete history
digest, final receipt digest, minimum publication count, corresponding
trusted prefix history digest and minimum journal count. History digests
are SHA-256 over a new domain plus canonical JSON array of ordered receipt
digests. Historical signatures and both fixed witness rosters are rechecked.
All local receipts must form one connected path from the genesis checkpoint
to the exact current journal checkpoint; omissions, extras, stale or
conflicting evidence fail closed. Historical checkpoints must verify as
authenticated prefixes; the final checkpoint must verify the whole journal.
Producer key reuse and cross-roster key/name reuse are refused.

Read-only transaction, no local or external anchor mutation. External pins
must be provisioned by an authenticated independent channel; replaying
both an old database and old external pins is not detected. No witness
rotation, network publication, organizational independence, actual remote
durability or runtime write gate is claimed. Existing v29.0 writers can
still create histories this candidate refuses. The 64-publication cap is
a conservative candidate bound; repeated journal replay is not optimized
and production throughput is unverified. Stable caller rosters and trusted
dedicated SQLite connection required. Tests use synthetic real signatures,
file-backed SQLite, two successive publications, prefix continuity,
privileged deletion, extra rows and read-only transaction boundaries.
No positive verdict grants execution permission.
