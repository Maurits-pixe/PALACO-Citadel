# PALACO RIO VisitCard v9.0 — Independent Root Publication & Time Authority Attestations

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, production
deployment, publication of a public website, privilege issuance or
incident-quarantine clearance.

## Verification chain

1. Revalidate the entire v7.3–v8.9 cryptographic evidence chain,
   including the independently pinned signed revocation-root lineage.
2. Require two independently provisioned Ed25519 publication observers,
   each signing a separately domain-separated receipt for **every**
   historical revocation root. The receipt binds exact root SHA-256,
   predecessor root, sequence, revocation-list SHA-256, observation
   timestamp and mandatory GO-13 HOLD.
3. Reject missing roots, missing/duplicated witness receipts, altered
   root subjects, invalid signatures, conflicting publication times,
   dates before signed root effective time and timestamp rollback.
4. Require two further independent Ed25519 time-authority keys with
   identities distinct from all existing roles. Each authority signs
   the exact transition SHA-256, historical position, v8.9 time-witness
   evidence SHA-256, and attested observation timestamp.
5. Reject missing or substituted transition attestations, signature
   forgery, authority key reuse, and time discrepancies exceeding
   30 seconds from the previously signed v8.9 observations.
6. Verify independently pinned SHA-256 digests of the **complete**
   publication receipt history and time-attestation history.
7. Emit VERIFIED_PUBLICATION_AND_TIME_INFORMATIONAL_GO13_HOLD only
   when all evidence matches. Execution permission remains false.

## Critical assurance boundaries

The new publication receipts **do not perform network publication**.
Their signatures prove only that holders of designated keys signed
the supplied claims. Neither an independent public transparency service
nor a trusted third-party clock is connected.

This implementation is **not RFC 3161 time-stamp token validation** and
must not be described as certified timing or proof of the physical
signature-generation moment. To achieve that assurance, real TSA
certificates and revocation validation, independently observed event
ordering, a continuously published append-only log and external
challenge custody are still required.

Distinct Ed25519 key bytes do not establish independently operated
organizations. The current module rechecks its supplied historical
bundles and externally supplied pins. A maliciously incomplete source
that also controls the external pin can evade the verification boundary.

The original fork quarantine and all GO-13 HOLD/DENY controls remain
binding regardless of a positive v9.0 verdict.
