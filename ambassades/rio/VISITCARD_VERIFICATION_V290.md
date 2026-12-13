# RIO VisitCard v29.0 — Authenticated Checkpoint Publication & Durable Recovery

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

Reconcile an independently pinned canonical publication receipt, signed by
two distinct Ed25519 publisher keys. It binds the exact previous and current
checkpoint digests and counts, producer/registry scope and both witness
roster digests. Publisher keys and names must be distinct from checkpoint
witnesses; publisher keys cannot reuse current or revoked producer keys.
The successor must advance the count and meet the external minimum count.

One BEGIN IMMEDIATE transaction replays the producer journal, verifies
the predecessor as an authenticated historical prefix and the successor as
the exact current journal checkpoint using v28.9, then stores the canonical
receipt. The same receipt can be reconciled idempotently after restart.
A different receipt sharing a predecessor, successor or receipt pin is
refused locally. Exact readback precedes commit; errors roll back. No
caller-owned transaction is committed or rolled back.

This is local receipt reconciliation, not remote network publication,
external anchor advancement, or autonomous recovery. The caller must
authenticate all external pins, including the predecessor and the current
receipt. The supplied minimum count applies to the successor; the older
predecessor is checked as an exact historical prefix, not as the current
minimum. A journal ahead of the proposed successor is refused. No
cross-database atomicity, global fork detection, or independent operator
identity is claimed. Receipt bytes are limited to 8192; local uniqueness
and append-only triggers are not privileged-writer protections. This API
does not gate the existing v28.8 writers or replace a runtime entry point.

Tests use synthetic genuine Ed25519 witnesses and publishers, file-backed
SQLite, restart, conflict, revoked key reuse and exact checkpoint replay.
No external publication service is connected. Historical raw packages
are not archived by this module. No verdict grants execution authority.
