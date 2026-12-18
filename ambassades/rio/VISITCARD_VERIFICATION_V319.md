# RIO VisitCard v31.9 — Constitutional Runtime Enforcement & Legacy Writer Exclusion

GO-13: DRAFT / HOLD / DENY. Atomic SQLite migration candidate.

The independently pinned migration witness pair signs federation, exact
legacy head/count, issuer and cancellation roster pins, frozen legacy
status and target runtime. Verify entire v31.8 history under BEGIN
IMMEDIATE; copy exact rows without changing entry hashes, preserve a
pending issue, store signed migration metadata, and install persistent
INSERT/UPDATE/DELETE refusal triggers on the legacy table. The new
table is append-only; migration metadata is frozen. Verify exact
persistent trigger SQL, old signed history and migrated prefix before
every new operation and after append. All changes are atomic, with
idempotent migration retry against the original legacy anchor.

Old v31.7/v31.8 writers targeting the legacy table cannot append after
successful migration, including ordinary other SQLite connections.
New APIs require the independently pinned migration digest and authority
roster; checkpoint binds migration digest. No automatic migration or
production changes. Triggers are not an administrator security boundary:
a privileged connection can drop/replace schema, forge new table rows,
or use separate databases. Audit detects missing guards and divergence
against authentic external anchors but cannot prevent arbitrary SQL
administrators from rewriting storage. No OS access controls, exclusive
service ownership, external anchor publication, or actual deployment.
Legacy readers and unrelated upstream writer APIs remain available.
No real external services or release authorization.
