# PALACO RIO VisitCard v8.1 — External Incident Custody & Signed Archive Handoff

**GO-13: DRAFT / HOLD / DENY.** No release, merge, production rollout,
key activation, website change or issuance.

## Handoff protocol

- Reverify the complete v7.3–v7.9 trust chain and the v8.0
  append-only fork-incident archive against externally pinned source
  sequence and SHA-256 head. A handoff is allowed **only** when the
  source is confirmed as FORK_INCIDENT_QUARANTINED_GO13_HOLD.
- Bind the exact canonical source archive snapshot to SHA-256; a handoff
  contains its digest, source sequence/head, unique transfer ID,
  sender/recipient identities and mandatory governance HOLD.
- Require three separate Ed25519 signatures over the same domain-separated
  handoff payload: one pinned sender and two distinct pinned recipients.
  Reuse of public keys across the three handoff signers is rejected.
- Record the signed handoff in its own SQLite destination register with
  a UNIQUE transfer ID, immutable UPDATE/DELETE triggers and one
  append-only SHA-256 chain. Use BEGIN IMMEDIATE plus an independently
  pinned destination sequence/head for compare-and-swap.
- Recheck the complete destination register after every write. Detect
  repeated transfer IDs, stale CAS pins, modified/removed records,
  missing signatures, recipient impersonation and mismatched archive
  digests.
- Every registration retains **RECORDED_QUARANTINED_GO13_HOLD**.
  Successful readback is informational and never grants authority.

## Security scope and limitations

The current handoff register stores a digest of a canonical archive snapshot
rather than the full exported archive bytes. A separate transport must
provide the bytes and match that digest; this module does not claim
to send a physical file or operate an external archival service.
Source snapshot readback and its append are not protected by a cross-database
atomic transaction; this prototype assumes the independently pinned source
head remains stable between inspection and digesting. In production the
source would need durable snapshot isolation or a second exact-head read.

SQLite immutability triggers are not sufficient against a fully privileged
database attacker. Current independent, off-host sequence/hash pins and
externally held sender/recipient trust roots are mandatory. The prototype
does not establish that the signing keys are operated by different humans
or institutions, nor does it provide remote public log availability.
An archived fork remains quarantined permanently; reconciliation alone
cannot clear it.
