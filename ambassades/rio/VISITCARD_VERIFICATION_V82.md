# PALACO RIO VisitCard v8.2 — Frozen Archive Snapshot & Recipient Readback

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout,
key activation, website publication, issuance or transfer authorization.

## Verification chain

1. Revalidate the v7.3–v7.9 historical trust proofs and v8.0 incident
   quarantine against a separately retained source sequence and head.
2. Open one SQLite snapshot read transaction and serialize the immutable
   source archive records in canonical byte-identical JSON. Reject a
   source that changed since the externally pinned checkpoint.
3. Reverify the existing v8.1 sender + two-recipient handoff signatures,
   the independent handoff register sequence/head and the exact registered
   transfer ID and signed handoff bytes.
4. Require the transported frozen snapshot and the byte copies returned
   by BOTH recipients to match exactly. A different byte length,
   whitespace encoding or archived record is denied even when semantically
   equivalent JSON.
5. Require each recipient to sign a separate Ed25519 readback attestation
   over transfer ID, handoff SHA-256, canonical source SHA-256, byte length,
   source sequence and source head. Prevent reused or forged attestations.
6. Match the complete signed readback collection and the handoff/snapshot
   digests against an independently retained canonical SHA-256 custody pin.
7. Emit VERIFIED_READBACK_INFORMATIONAL_GO13_HOLD only on success;
   execution_permitted remains permanently false.

## Operational limitations

The module verifies supplied recipient bytes and signatures; it does not
physically transfer data to an external provider, operate an archival
service, or establish that a recipient actually retained the snapshot
after signing. SQLite snapshot isolation applies to a single connection
and cannot replace off-host immutable custody.

The v8.1 handoff records contain a digest of a canonical archive snapshot;
v8.2 adds direct verification of exact snapshot bytes. Independently
trusted keys, independently stored high-water pins and real-world witness
independence remain mandatory external requirements. Cross-site Byzantine
consensus, actual signed retention receipts and certified time sources
are not provisioned.

A fork incident stays permanently quarantined after successful readback.
No evidence acceptance can override GO-13 HOLD/DENY.
