# PALACO RIO VisitCard v8.0 — Independent Fork Evidence Archive

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, production
deployment, public-site change, or issuance. All outputs are informational.

## Evidence chain

1. Revalidate v7.3–v7.9 using their independently pinned roots and
   the complete dual-custodian historical checkpoint chain.
2. Require a *cryptographically proven* fork: the original historical
   checkpoint and an alternative must both verify under the SAME
   pinned custodian key, for the SAME epoch and predecessor, but have
   DIFFERENT signed payloads. Invalid claims must not be recorded.
3. Two independent v7.9 observer keys must sign each immutable archive
   entry with explicit Ed25519 domain separation, event type,
   sequence, previous SHA-256 head and HOLD governance policy.
4. Save the canonical signed evidence and its cryptographic chain head
   transactionally in an append-only SQLite table protected by
   UPDATE/DELETE triggers. Check the entire archive both before and
   after writing, under BEGIN IMMEDIATE and independent CAS pins.
5. Reject missing/duplicated fork claims, forged/missing signatures,
   malformed evidence, journal alterations and rollback.
6. Permit a separate signed RECONCILIATION_NOTE only if it references
   an existing verified fork, includes an independently digestible
   note hash, and preserves all original entries. A note **never**
   removes the fork or changes its quarantine status.
7. Return FORK_INCIDENT_QUARANTINED_GO13_HOLD whenever the archive
   contains verified fork incidents, including after reconciliation.

## Boundaries and operational assumptions

- The SQLite no-update/no-delete triggers protect the normal application
  write boundary, not a fully privileged attacker able to drop triggers.
  Independently retained high-water sequence/head pins are mandatory to
  detect rollback or truncation.
- Two signatures using synthetic keys do not establish human independence.
  No external witness service, durable off-host archive, trusted operational
  clock, production key custody, or public transparency log is provisioned.
- v8.0 is a **read-only verification and quarantined recording** capability;
  it does not settle disputes, authorize recovery, revoke identities,
  change the live RIO preview or alter the GO-13 release decision.
- Absence of a supplied fork is not proof that no hidden fork exists.
