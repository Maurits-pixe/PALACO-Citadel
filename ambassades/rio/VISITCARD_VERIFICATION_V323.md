# RIO VisitCard v32.3 — Durable Gateway Session Ledger & Authenticated Service Receipts

GO-13: DRAFT / HOLD / DENY. Linux candidate, verification only.

A v32.3 APPEND policy pins a separate receipt witness pair alongside
the v32.2 gateway and client rosters, peer UID/GID, service attestation,
activation and history anchors. A new domain-separated client request
binds the signed policy and fresh challenge to the exact event and
permit. Only APPEND is supported by this endpoint; v32.2 INSPECT remains
available. No untrusted SQL, paths, signer or runtime configuration.

The trusted service invokes the existing v32.0 atomic writer through a
private pre-commit extension point. The writer verifies event/permit
history before calling that extension. The extension verifies receipt
role separation, creates/checks the session schema, signs the exact
policy, request, challenge, event, permit, sequence, predecessor and
entry hash under the receipt domain, verifies both signatures, inserts
and reads back the session. Event, permit and session commit together.
Any signing or insert failure rolls back the transaction. An immutable
session table refuses duplicate challenge, request or sequence as well
as ordinary UPDATE/DELETE/REPLACE. The public v32.0 record API is unchanged.

Receipt bytes are delivered only after commit. Failure to deliver after
an attempted append is indeterminate, not proof of rollback. Recovery
never writes or retries: with independently trusted current anchors and
the old policy/request pins, it matches the historical entry and permit,
re-verifies the policy, request and receipt, then returns the same bytes.
A missing row is indeterminate, not proof of nonexecution. Receipts
signed during a transaction are not in themselves proof that it committed;
the signer is trusted not to release them prematurely.

Scope limitations: trusted in-process signer callback (no actual HSM or
external service), no budget for signer/local replay, no OS isolation,
fixed key rosters, no durable global high-water checkpoint for the session
table. A privileged administrator can bypass or replace the schema or
restore a database. Older gateway/writer paths are not disabled by this
candidate and do not produce session receipts. Per-request reconciliation
does not certify complete session history. Tests use synthetic keys,
file-backed SQLite and local socketpairs; no production activation,
merge, deployment, independent operator assurance or authority grant.
