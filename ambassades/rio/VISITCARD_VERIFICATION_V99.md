# PALACO RIO VisitCard v9.9 — Independent Gossip Receipt Registry & Durable Conflict Quarantine

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, release,
production rollout, public-site change, incident clearance or identity issuance.

## New offline verification

1. Revalidate the v9.8 two-witness full-history gossip evidence.
2. Require two independently pinned Ed25519 receipt authorities distinct
   from gossip witnesses, archive publishers and archive custodians.
3. For **every** historical gossip observation, require two authentic,
   domain-separated signed receipt envelopes. Each binds the exact
   observation SHA-256, witness identity, sequence, receipt authority,
   receipt timestamp and mandatory GO-13 HOLD.
4. Refuse missing, duplicated or substituted receipts, forged signatures,
   witness misbinding, sequence confusion and replay of receipt-authority
   claims. The canonical complete receipt history is checked against
   both independent SHA-256 and Merkle pins.
5. Replay a bounded, canonical conflict ledger. Each record links its
   predecessor SHA-256, consecutive sequence, affected gossip witness,
   affected observation sequence, exact canonical observation SHA-256,
   conflicting observation SHA-256, immutable QUARANTINED status
   and mandatory GO-13 HOLD.
6. Verify an independently pinned historical conflict prefix, ledger
   terminal SHA-256 and Merkle root. Refuse deleted or substituted
   historical incidents, wrong predecessor links, duplicate conflict
   records and any attempt to mark an incident RESOLVED.
7. **Any** recorded conflict, even if its digest and predecessor
   chain verify, returns `DURABLE_CONFLICT_QUARANTINE_HOLD`. A
   newly supplied signed v9.8 split-view allegation cannot be
   used to lift existing quarantine.
8. The result is informational. `execution_permitted()` remains
   unconditionally false.

## Architectural and evidence boundaries

This module verifies a **supplied** archive of independently pinned
receipts and historical conflict entries. It does NOT implement a
networked receipt delivery service, external database, append-only
storage engine or public witness gossip network. Cryptographic
integrity cannot prove that all third-party observations were supplied.

Ledger conflict entries are hash-linked but **not independently
signed individual allegations in v9.9**. Their history is
externally anchored, and the original signed gossip-conflict
proof must be verified by v9.8. A recorded conflict without an
attached signed alternate observation is sufficient for HOLD,
not sufficient to claim an independently established incident.
A future phase should cryptographically bind every conflict
record to the exact original signed split-view evidence.

Different Ed25519 key values alone do not prove independent
organizational custody. External high-water pins, private-key
separation and immutable off-host archives remain operational
requirements.

The v9.9 unit suite mocks the v9.8 outcome only to isolate this
new receipt and ledger boundary. Upstream cryptographic tests
and v9.5 real offline signed RFC 3161 integration remain required.
**GO-13 stays DRAFT / HOLD / DENY** regardless of a passing suite.
