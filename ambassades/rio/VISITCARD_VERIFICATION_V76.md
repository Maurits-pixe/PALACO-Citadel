# PALACO RIO VisitCard v7.6 — Independent Revocation Custody

**State: DRAFT / GO-13 HOLD / DENY.** This module is informational only,
with no authority to deploy, merge, issue, release, or activate keys.

## Verification obligations

1. Revalidate the v7.3 auditor-succession and notary histories, v7.4
   independently anchored TSA and revocation evidence, and v7.5
   dual-source freshness and witness attestations.
2. Pin the revocation authority key and identity independently of the
   revocation data; prohibit reusing either custodian key or identity
   from the previously trusted security roles.
3. Reverify each revocation entry as a separate domain-separated Ed25519
   signature and a contiguous sequence beginning at the known genesis hash.
4. Calculate each event's canonical SHA-256 head and require a separately
   retained high-water sequence **and** terminal hash. Reject missing,
   reordered or altered events and attempted rollback.
5. Require the signed revocation snapshot to contain **exactly** the keys
   and revocation-effective times in the independently pinned complete event
   history. Reject omitted tombstones and duplicate keys.
6. Verify two separately pinned custody signatures over the terminal head,
   event count and snapshot digest; constrain their observation times to
   the trusted independent clock and snapshot time.
7. Return informational verification only; all seven pre-existing external
   release blockers remain active.

## Limits

Local sequence consistency alone **cannot prove the global completeness**
of revocations. That requires an independently maintained and trusted
high-water pin that is demonstrably current, an anti-equivocation policy,
and evidence that all authorized revocation publishers are represented.
This prototype does not implement a production transparency service,
persistent external custody, RFC 3161 validation, trusted timestamping
infrastructure, or actual out-of-band custodians. Synthetic test keys
must never be treated as production identities.

A *passing test* does not remove a release blocker or authorize public
changes. No production issuance, external authority, merge, deployment,
or website modification.
