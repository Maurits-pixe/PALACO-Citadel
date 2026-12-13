# RIO VisitCard v30.3 — Historical Reconciliation Snapshot & Independent Receipt Ledger

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

Capture only the four fixed source tables read by v30.2 and its upstream
verifiers, plus the complete public evidence configuration. Require a
verified existing v30.2 receipt. Capture under a read transaction; sign
the immutable wire digest with a separately pinned archivist pair, bound
to federation, incident and attestation. Record under BEGIN IMMEDIATE
after independently replaying the historical tables in a fresh private
SQLite database with hardcoded schema and checking exact live rows
and receipt. No arbitrary SQL/schema is restored. Existing identical
archives may be retried after live extension; distinct archives cannot
overwrite the original. Archive pair must be disjoint from all verified
local historical roles and producer fingerprints.

An independently pinned, signed archive set checkpoint binds exact
incident/snapshot/seal triples and previous set. All previous entries
must survive. Full audit replays every archive against its original
public evidence and compares the surviving v30.2 receipt. Exact counts
reject unarchived receipts and missing archives. This is historical
verification only; current registry and incident integrity still require
their separate fresh verifiers. No production database rollback.

Conservative limits: 64 archives, 64 MiB total archive wire and seals,
16 MiB per wire, 6 MiB source-row and 6 MiB readiness-wire budgets,
inherited v28.6 container/node/scalar limits (notably 8192 entries per
container). Large configurations can be refused, including before full
federation scale; this is not a full-scale archival design. The caller
must supply stable public-only configuration and externally authenticated
pins. Never pass private keys or credentials. Public evidence can contain
sensitive operational metadata; no encrypted archive or retention policy
yet. No independent external publication, operator independence, global
consensus, trusted time or administrator-proof storage. A simultaneous
rollback of local and external anchors remains out of scope. Existing
writers are unchanged; no verdict authorizes execution.
