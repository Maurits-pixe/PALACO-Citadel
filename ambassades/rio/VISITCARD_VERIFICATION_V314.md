# RIO VisitCard v31.4 — Durable External Evidence Ledger & Independent Publication Receipts

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

Verify the full current v31.3 evidence and governance source within
one transaction. Persist canonical signed evidence and audit checkpoint
envelopes, exact evidence digests/sizes, and independently signed
publication receipt. No opaque evidence bodies or keys are stored.
A separate fixed Ed25519 publisher pair signs sequence, prior head,
bundle digest, source audit/head and evidence set. Pair is disjoint
from all known historical/current roles. Receipts attest a publication
claim only; no external endpoint is contacted or delivery proven.
One publication per strictly increasing source audit sequence; exact
latest retry with current head is idempotent. Local append-only table,
BEGIN IMMEDIATE, compare-and-set head/count and full readback before
commit. Up to 64 bundles, each 96 KiB, receipts 8 KiB.

Read-only audit rechecks the full current source, exact historical
source audit ledger rows and signatures, historical evidence
attestations, signed set checkpoints and receipt chain. Independent
caller-authenticated head/count, trusted prefix and latest receipt
digest required. Historical evidence bodies are not available in
this ledger and are not rehashed; the latest bodies are fully
verified by v31.3. Fixed rosters; no publisher succession. Stable
caller-owned input required during bounded two-pass capture.
No actual external publication or freshness, no content compliance
verification, no production key management or release authorization.
No deletion of original blockers. No deployment or merge.
