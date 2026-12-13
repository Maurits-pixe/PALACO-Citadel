# RIO VisitCard v30.2 — Independent Reconciliation Attestation

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

A fixed separate attestor pair signs the original incident digest,
complete v30.1 checkpoint and set digests, v30.0 resolution digest,
current observer digests, readiness evidence and membership digests.
Full incident set reconstruction, original conflict audit, full current
v29.9 registry replay, selected history inclusion and registry-signed
reconciliation verification are performed within one SQLite transaction.
Attestors and incident anchors must be distinct from each other and
all current/historical local roles and producer keys. Historical conflict
evidence remains intact.

Atomic append-only receipt persistence, exact readback, idempotent retry
and one immutable attestation per incident (512 receipts, 8192 bytes).
A distinct valid candidate for the same incident is refused rather than
overwriting the first. Read-only inspection repeats all verification and
checks the exact stored receipt. The signed attestation is stored; the
full historical input configuration, resolution and checkpoint bytes
must be retained separately by the caller. A later incident-set extension
requires the corresponding original inputs to audit this receipt; this
API does not implement full historical snapshot replay of an old set.

No incident closure, governance authorization, external publication,
global consensus, proof of independent operators or trusted time. No
administrator-proof storage or complete externally anchored receipt
history yet. The receipt is bound to the exact authenticated input pins,
not an actual global resolution. External trust inputs and stable
caller configurations plus a dedicated trusted SQLite connection are
required. No existing writer is changed. Synthetic signatures and inherited
file-backed fixtures test the candidate. No verdict grants execution.
