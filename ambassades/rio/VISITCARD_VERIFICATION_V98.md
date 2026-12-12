# PALACO RIO VisitCard v9.8 — Independent Witness Gossip & Cross-Checkpoint Equivocation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout,
key activation, website publication, identity issuance or quarantine
clearance.

## Verification chain

1. Revalidate the v9.7 archive checkpoint publication layer, which
   itself requires the v9.6 TSA archive and historical cryptographic
   verification.
2. Require two independently pinned Ed25519 gossip witness identities
   and public keys, distinct from v9.7 publication witnesses and
   v9.6 archive custodians.
3. For each witness require a complete ordered chain of domain-separated
   signed observations, one for **every** supplied publication checkpoint.
   Every observation binds its sequence, exact published envelope SHA-256,
   cumulative publication Merkle root, previous signed observation hash,
   timestamp and mandatory GO-13 HOLD.
4. Recompute the complete witness chains, rejecting gaps, truncation,
   signature forgery, boolean sequence confusion, key reuse and
   timestamp rollback/future claims.
5. Check every independently retained per-witness predecessor history
   and its SHA-256 high-water head against the complete new history.
   Reject replacement or shortened historical prefixes.
6. Compare the canonical combined two-witness full-history digest and
   Merkle root with independent externally supplied SHA-256 pins.
7. For separately supplied signed conflicting observations, verify the
   actual witness signature before comparing the alleged alternate
   state to the canonical record. A genuine alternate observation for
   a previously committed sequence returns
   `QUARANTINED_CROSS_CHECKPOINT_EQUIVOCATION`; a forged accusation
   is rejected as invalid trust evidence.
8. The result is informational only and never grants execution,
   changes identity authority or lifts GO-13 HOLD/DENY.

## Trust assumptions and limitations

This is **offline verification of supplied gossip histories**, not an
operational peer-to-peer gossip network or automatic external feed.
Independent delivery, off-host retention, complete witness coverage
and real-world operator custody remain unproven.

The module cannot discover a malicious alternative history that nobody
submits. Two distinct keys are not sufficient proof that the signers
are physically separate or non-colluding. Independently pinned
high-water records and out-of-band witness custody are essential.

The v9.8 regression suite mocks the v9.7 outcome solely to isolate
its own trust boundary. Upstream v9.7 and the real offline v9.5
cryptographic RFC 3161 integration suites remain separate,
mandatory checks.

All evidence conflicts remain in quarantine; there is no automated
dispute resolution, merge, production release or authorization bypass.
