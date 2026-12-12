# RIO VisitCard v29.2 — Historical Publication Witness Succession

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

This read-only candidate verifies v29.0 receipts using the publisher roster
valid at each publication index. Checkpoint witnesses remain fixed.
Every rotation replaces both publisher names and keys and is signed by
both outgoing and incoming pairs under separate domains. The signed
subject binds producer, registry, genesis, generation, effective publication
index, preceding receipt digest and preceding rotation digest.
All historically used publisher names and keys are retired permanently
within the pinned succession. Reuse of checkpoint witnesses or current
and revoked producer keys is refused. Exact external full succession and
trusted prefix pins (including an explicitly permitted empty prefix),
current roster, receipt history and genesis pins are required. The entire
journal and every checkpoint remain verified. Rotations cannot occur
before publication 2 or after the last supplied receipt.

Limits: 64 publications, at most 63 rotations, 16384 bytes per rotation.
This is cooperative rotation, not emergency recovery of lost or compromised
outgoing keys. No trustworthy wall clock, independent operator proof,
external publication, irreversible external pin advancement or writer gate
is claimed. v29.0 writers remain unchanged. The new verifier is not a
runtime deployment. Stable caller rosters and dedicated trusted SQLite
connection required. Rollback of both database and external anchors is
not detected. Tests exercise real synthetic signatures and file-backed
journal fixtures, including rotated receipts, retired-key reuse, missing
rotation, incorrect predecessor and signature tampering. No verdict grants
execution authority.
