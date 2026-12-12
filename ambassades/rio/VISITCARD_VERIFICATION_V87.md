# PALACO RIO VisitCard v8.7 — Independent Transport Witness Succession

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, production
deployment, public-site change, incident clearance or issuance.

## Evidence verification

1. Revalidate the v7.3–v8.6 historical trust and signed transport
   observation chain before accepting witness-succession evidence.
2. Start from an independently pinned historical transport witness ID
   and 32-byte Ed25519 public key, distinct from issuers, senders
   and recipients.
3. Require a *complete* chronological sequence of bilateral succession
   declarations. Each declaration binds sequence, previous SHA-256 head,
   old and new witness identities, exact public key bytes and HOLD.
4. Require the previous witness and the successor to independently sign
   the same domain-separated succession payload with their own keys.
   Reject lost predecessor, forged signatures, reintroduced identities
   or keys, skipped positions, and identity/key rollback.
5. Replay the full signed succession history to derive a new terminal
   SHA-256 head; compare it to an independently retained head and
   independently pinned digest of the complete event history.
6. Reverify v8.6 dispatch and reception statements under the EXACT
   latest successor identity/key. Earlier witnesses cannot sign fresh
   transport statements following a verified transition.
7. Emit VERIFIED_SUCCESSION_INFORMATIONAL_GO13_HOLD only when the
   complete evidence is valid; execution_permitted remains false.

## Security scope and limitations

A bilateral succession signature authenticates two key holders, not
that they represent distinct people or independent organizations.
This version deliberately uses deterministic event order and an
off-host high-water sequence/head; it does not provide key activation,
live certificate validation, trusted timestamp authorities, remote
transparency logging or globally detectable equivocation.

This v8.7 module verifies signed historical transitions supplied to
it and the latest v8.6 delivery attestation; a physically independent
event-ingestion service and periodic external checkpoint publication
are still necessary for autonomous trust. Previous release blockers
remain active.
