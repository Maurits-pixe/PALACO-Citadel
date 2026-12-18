# RIO VisitCard v32.0 — Constitutional Runtime Boundary & Independent Migration Attestation

GO-13: DRAFT / HOLD / DENY. Candidate only.

After v31.9 migration, a separately pinned writer witness pair signs
the exact activation base head/count, migration hash, and canonical
SQLite schema hash (target tables, indexes and triggers). Staging is
rolled back before signing; activation recomputes under BEGIN IMMEDIATE.
Append-only activation and permit tables plus persistent INSERT gates
on the migrated table and permit table refuse ordinary v31.9 writers.
Each new event requires two Ed25519 signatures over its exact hash,
entry hash, sequence, predecessor, activation and publication head.
A connection-local one-shot function admits only the exact permit
and event insert in that order. Both are atomically persisted, fully
replayed, and the gate is removed after the transaction. Every later
inspection verifies exact activation, schema, prior migration, history
and all post-activation permits. Prior prefix is not rewritten.

Scope: this is an application-level SQLite boundary, not a sandbox or
OS privilege boundary. A privileged client can register its own UDF,
disable/drop triggers, alter schema or manipulate another database.
The externally pinned activation and subsequent history anchors are
required. No external publication, trusted time, operator independence
or operational authorization. The existing read/collect APIs remain
available; unrelated upstream writers are not gated. No production
activation, merge or deployment. Tests use synthetic keys.
