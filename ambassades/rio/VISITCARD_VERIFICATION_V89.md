# PALACO RIO VisitCard v8.9 — Authenticated Revocation Root Lineage & Historical Effective-Time Proofs

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout,
key activation, website publication, release or authority escalation.

## Cryptographic verification

1. Revalidate the v7.3–v8.8 chain, including external transport checkpoints,
   signed witness succession, dual transport witness attestations and historic
   revocation evidence.
2. Require an independently pinned Ed25519 revocation authority distinct
   from the original/current transport witnesses, time witnesses, issuer,
   sender, recipients and external checkpoint observers.
3. Replay an ordered, bounded sequence of domain-separated, authority-signed
   revocation roots. Every root contains a monotonically increasing sequence,
   the SHA-256 digest of its immediate predecessor, its revocation-list digest,
   an effective timestamp and mandatory GO-13 HOLD.
4. Require the final root to match a separately pinned SHA-256 terminal head
   and the complete v8.8 revocation-history digest. Refuse missing links,
   duplicate positions, invalid authority signatures and root-time rollback.
5. For each v8.7 witness transition require two different independently
   pinned Ed25519 time witnesses to sign the identical transition digest,
   sequential position and historic baseline key reference.
6. Reject missing/duplicated witnesses, split observed times greater than
   30 seconds, rewound transition order and unpinned time evidence.
7. Compare each old transport witness against its authenticated historical
   revocation entry; refuse a claimed transition occurring on or after the
   old key's effective revocation.
8. No verified transition may grant execution; permanent incident quarantine
   and GO-13 HOLD/DENY remain in force.

## Trust assumptions and limitations

The revocation-root lineage binds a succession of signed revocation-list
digests, but only the final revocation-list contents are supplied and
checked by this v8.9 interface. Earlier root digests do not, on their
own, prove that all intermediate historical lists were published or
available to an independent party.

Two signed transition-time observations are still testimony of keyholders;
they are not RFC 3161 trusted timestamps, certified clock attestation or
tamper-proof proof that a signature was actually produced at that instant.
A malicious pair could collude or backdate both observations. Independent
time services, authenticated publication of historical revocation snapshots,
non-colluding external key custody and continued off-host high-water pins
are required for production-grade trust. The protocol is a draft
verification layer only.
