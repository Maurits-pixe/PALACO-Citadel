# PALACO RIO VisitCard v8.6 — Independently Witnessed Challenge Delivery

**Release gate: GO-13 DRAFT / HOLD / DENY.** No merge, key activation,
production deployment, public-site change, or issuance.

## Evidence verification

1. Revalidate the v7.3–v8.5 trust chain, including dual-recipient readback,
   signed challenge issuance and externally pinned retention registers.
2. Require an independently pinned Ed25519 transport observer with identity
   and public key distinct from the issuing authority, sender and recipients.
3. Accept a separately signed dispatch claim for exactly one challenge nonce,
   signed issuance SHA-256, delivery ID and observed send timestamp.
4. Require the dispatch timestamp to lie inside the signed issuance window.
   Bind two separate signed receive claims to the same delivery ID, issuance,
   nonce and exact corresponding v8.5 response digest.
5. Reject observations where the received response predates dispatch, the
   recipient-reported response timestamp precedes dispatch, reception occurs
   after expiry, or declared transport duration exceeds 300 seconds.
6. Verify a separately retained SHA-256 digest of the complete dispatch and
   receipt evidence, including order; reject forged or reused recipient claims.
7. Emit VERIFIED_DELIVERY_INFORMATIONAL_GO13_HOLD only on success.
   Every result leaves GO-13 and the fork quarantine unchanged.

## Assurance limitations

An Ed25519-signed transport observation is only evidence that the holder
of the witness key signed that timestamp and message. This verifier does
not attest the actual network send/receive events, nor does it provide an
independent trustworthy timestamp authority or a secure hardware clock.
A compromised observer could sign fabricated or backdated observations.

This version does not implement network transport or independently log
dispatch/receipt timestamps at server boundaries. Real assurance needs
off-host witness infrastructure, measured network events, independently
secured clocks, causal challenge delivery, current revocation status for
witness keys, and durable externally pinned transport logs. Synthetic
test keys and local fixtures are not real-world delivery attestations.

The external trust requirements and original GO-13 HOLD/DENY remain in force.
