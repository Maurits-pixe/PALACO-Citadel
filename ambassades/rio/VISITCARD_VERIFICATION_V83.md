# PALACO RIO VisitCard v8.3 — Durable Recipient Retention

**GO-13: DRAFT / HOLD / DENY.** No production release, merge, website
publication, issuance, permission upgrade, or key activation.

## Verification chain

1. Revalidate the v7.3–v8.2 security chain, including source archival
   quarantine, signed sender handoff, independently retained high-water
   pins and two signed byte-exact recipient readbacks.
2. Require two independently keyed recipients to sign separate
   domain-separated retention statements binding the exact transfer ID,
   source sequence and head, snapshot hash, byte size and retention
   epoch. Require the GO-13 HOLD flag in every claim.
3. Save both verified statements as one canonical record in a
   transactionally appended SQLite SHA-256 chain, with a UNIQUE transfer
   ID and immutable UPDATE/DELETE triggers at the application boundary.
4. Reverify the full historical retention chain under a separate
   independently stored terminal sequence and SHA-256 pin.
5. Reject replayed transfer IDs, stale compare-and-swap pins,
   malformed signatures, contradictory source-state digests for the
   same source sequence, and erased or rewritten records.
6. Maintain the original fork quarantine; neither registration nor
   positive readback provides execution permission.

## Assurance limitations

Retention claims attest receipt and stated intended custody; they do
**not** prove future availability or survival of data at physically
separate institutions. A production-grade service must add externally
operated durable object storage, independent read-after-write probes,
expiry and deletion controls, periodic availability checks, external
trust-root management, and current off-host high-water pins.

The conflict guard examines the entire supplied local registry, not
undisclosed remote registries. It cannot certify global absence of
equivocation. SQLite triggers can be removed by an administrator; the
external head pin is required to detect post-hoc tampering.

All seven pre-existing external GO-13 release blockers remain active.
