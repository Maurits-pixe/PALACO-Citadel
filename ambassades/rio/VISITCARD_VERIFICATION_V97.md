# PALACO RIO VisitCard v9.7 — Independent Archive Publication & Split-View Quarantine

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, production
deployment, public-site change, identity issuance or quarantine clearance.

## Verification chain

1. Revalidate the v9.6 TSA archive verification layer, including the
   upstream v9.4 authenticated RFC 3161 and CMS signer checks.
2. Require two independently pinned Ed25519 publication observers,
   distinct from the archive and CRL custodians. Both must sign the
   **same** domain-separated checkpoint-publication payload.
3. Bind each publication to a consecutive sequence, SHA-256 digest of
   the complete previous publication envelope, TSA archive Merkle root,
   archive size, pinned TSA archive checkpoint and current evidence
   manifest. The subject retains GO-13 HOLD.
4. Replay the complete signed publication history, refusing missing
   signatures, altered links, duplicate sequence positions and
   backwards-moving publication timestamps.
5. Check full-prefix consistency against an independently retained
   publication high-water sequence, previous complete history and
   predecessor Merkle root. Reject rollback, fork or stale parent.
6. Compare the new complete publication-history digest and Merkle
   root against independently pinned SHA-256 values.
7. For separately supplied signed split-view allegations, verify
   the offending observer's Ed25519 signature over the exact
   alternate payload. A **single authentically signed inconsistent
   view at an existing sequence** triggers
   `QUARANTINED_SIGNED_SPLIT_VIEW`. Unauthenticated or malformed
   allegations are themselves rejected.
8. Require the latest signed publication to bind the **exact**
   v9.6 archive checkpoint, manifest and Merkle head. Verification
   remains informational and execution is always denied.

## Scope and trust limits

The module verifies **provided and independently pinned records**. It
does not publish records to a third-party transparency service, fetch
independent witness observations or autonomously discover malicious
forks. Supplying no conflicting evidence does not establish that no
split views exist. Independent off-host storage, complete witness
coverage, real distribution and a public gossip/consistency protocol
are still necessary.

Two different Ed25519 keys do not by themselves establish separation
of organizations or non-collusion. Predecessor pins and complete
historical records must be obtained from an independently trusted
source. In this draft implementation, a split-view claim is checked
cryptographically, but there is no automated incident-recovery
workflow or release authorization.

The v9.7 tests exercise the publication boundary with a mocked v9.6
verdict. The upstream v9.6 unit tests and v9.5 real offline signed
RFC 3161 integration tests remain separate and mandatory.

**Any split-view, malformed trust root, rollback or missing evidence
preserves GO-13 DRAFT/HOLD/DENY.**
