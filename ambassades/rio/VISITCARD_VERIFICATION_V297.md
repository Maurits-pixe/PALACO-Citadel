# RIO VisitCard v29.7 — Independent Quarantine Ledger & Federated Readiness

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

A fixed externally pinned federation witness pair signs two domain-separated
envelopes. Tenant membership binds the exact Mundo/Citadel pair, producer,
registry, governance roster and reviewer roster. A quarantine checkpoint
binds that membership digest, the complete canonical sorted set of local
v29.6 incident digests and the exact externally pinned previous set.
Every previous incident must still be present. All reports must be canonical,
hash-valid, explicitly QUARANTINED/HOLD/DENY and match the requested tenant.
Foreign-tenant records, absent previously anchored records, extra unanchored
records and invalid signatures fail closed. Full v29.6 verification and
historical cross-role key separation remain mandatory in the same read
transaction. The two federation keys cannot reuse any historical operational,
governance or review keys, nor current/revoked producer keys.

The legacy table has no chronological index: this is set continuity, not
an ordered journal or proof of when incidents occurred. An absent table is
an empty set only if the external checkpoint and prior set permit it.
The legacy reports lack producer/registry fields; a dedicated tenant
database and correct external membership provisioning are required.
A signed set attests the stored reports, not the truth of every original
incident. No global unique membership registry, routing, cross-database
transactions, independent operator proof or actual external publication.
No claim of freshness if both local data and external pins are rolled back.
No existing writer or execution path is changed. Limits remain 512 incidents,
8192 bytes per envelope/report and existing v29.6 evidence limits.
Synthetic Ed25519 signatures and inherited SQLite fixtures test the candidate.
No positive verdict grants authority.
