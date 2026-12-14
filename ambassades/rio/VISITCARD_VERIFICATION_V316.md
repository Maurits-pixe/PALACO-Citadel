# RIO VisitCard v31.6 — Durable External Retrieval Evidence & Independent Custody Checkpoints

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

Collect two fresh challenge-signed v31.5 responses after full local
verification; recheck source after network I/O. Enforce a 15-second
monotonic acceptance budget around the two network operations; no
forced interruption of a blocking socket, no aggregate deadline for
local cryptographic replay. Return canonical public proof bytes and
digest without storage. The separate record API verifies every response
and its exact original publication receipt before append. Imported
proofs establish historical signature validity, not fresh local
challenge issuance or transport provenance.

Append-only SQLite table, BEGIN IMMEDIATE, independently expected
head/count, exact readback, latest exact retry, one proof per strictly
increasing publication count. All challenges unique across recorded
history. Fixed route and archive rosters, bounded 64 records and
36 KiB per proof. Read-only inspection verifies full current publication
history and every historical response without network calls. Distinct
checkpoint witness pair signs count, head, minimum prefix, latest proof
and publication/route/roster anchors. Checked against captured historical
roles. Caller retains authentic external anchors and stable inputs.

No real endpoints configured or contacted by tests. Synthetic responses
do not establish external custody. No hard network cancellation,
trusted wall-clock time, remote checkpoint publication, roster
succession, or proof of continued remote retention. No storage of
secret keys or original opaque blocker evidence. Local append-only
triggers are not administrator-proof. No operational authorization,
merge or deployment.
