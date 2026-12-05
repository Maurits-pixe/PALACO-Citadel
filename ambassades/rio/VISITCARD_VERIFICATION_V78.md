# PALACO RIO VisitCard v7.8 — Historical Transparency Inclusion

**GO-13: DRAFT / HOLD / DENY.** This module never authorizes release,
merge, key activation, production execution or public-site changes.

## Checks

1. Fully verify v7.3 through v7.7 before accepting v7.8 history.
2. Replay all signed revocation event bytes from the independently pinned
   v7.6 high-water ledger. Compute a domain-specific SHA-256 hash chain
   for every event prefix, including the empty genesis prefix.
3. Require both separately pinned custodians to sign one historical
   prefix checkpoint for every epoch, bound to the previous checkpoint
   SHA-256, event count, prefix hash, observed time and GO-13 HOLD.
4. Require the exact same event count and prefix state from both
   custodians for each epoch, with monotonically nondecreasing counts.
5. The final epoch must commit the COMPLETE previously verified revocation
   event history; it must be fresh against the independently supplied clock.
6. Verify terminal historical checkpoint hashes and a canonical bundle
   digest against separately held independent pins.
7. For nonempty event histories, require one distinct inclusion claim
   for each event, bound to the actual cryptographic event digest,
   a committed epoch and the computed replay prefix.

## Distinguishing the construction

This is **full-replay hash-chain inclusion**, not an RFC 6962/9162 Merkle
inclusion or consistency proof. The verifier checks the entire supplied
event stream; it does not supply logarithmic-size audit paths.
Completeness still relies on an independently maintained CURRENT high-water
pin and independently operated custody. The prototype does not guarantee
public log availability or detect globally hidden views in collusion
scenarios. Cross-epoch history cannot be manufactured from synthetic
timestamps alone.

The v7.7 check freezes its historical snapshots to one current revocation
state; v7.8 independently binds revocation prefixes across epochs.
Real external transparency-log operation and third-party key custody are
not provisioned. Offline tests remain informational only.
