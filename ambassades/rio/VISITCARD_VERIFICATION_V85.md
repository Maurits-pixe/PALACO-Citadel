# PALACO RIO VisitCard v8.5 — Independent Challenge Issuance & Time-Bound Responses

**GO-13: DRAFT / HOLD / DENY.** No release, merge, activation,
production deployment, issuance of privileges or public-site changes.

## Verification chain

1. Revalidate exact v8.2 dual-recipient snapshot readback, independently
   pinned v8.3 retention ledger and the complete v8.4 challenge journal.
2. Require the exact signed v8.4 challenge to be present in the pinned
   challenge journal. Unregistered or altered challenges are denied.
3. Independently pin a third Ed25519 issuer public key/identity, distinct
   from the sender and two recipients, for a separately domain-separated
   signed issuance record. The issuer binds the challenge SHA-256,
   256-bit nonce and an explicit issuance/expiry interval.
4. Maximum issuance window: 300 seconds. An independently supplied
   timezone-aware trusted clock must not be more than 30 seconds before
   issuance or 30 seconds after expiry; fail closed otherwise.
5. Both recipients sign separate time-attestation statements over the
   issued challenge digest, their exact v8.4 signed byte-range response,
   the challenge hash, nonce, observed timestamp and mandatory HOLD.
   Responses outside the signed interval are refused.
6. Verify a separately pinned SHA-256 digest of the issuance and both
   attestations to prevent rewriting or reordering the evidence.
7. Successful results are informational only:
   VERIFIED_TIMED_INFORMATIONAL_GO13_HOLD. Execution is always denied.

## Security scope and limitations

A signed timestamp supplied by a recipient is **not independently verified
proof of when the recipient performed the readback**. A malicious recipient
could backdate the timestamp or have precomputed a byte-range response.
This prototype requires an external trusted clock for validation, but
does not yet use an independent network challenge-delivery server,
hardware-attested response time, unpredictable issuance from an external
entropy source, or verifiable latency-bound request/response transport.
It cannot prove actual response causality or ongoing remote retention.

A real anti-precomputation claim requires unpredictable issuance under
independent operator control, independently observed send/receive times
and physically independent storage readback. The v8.4 nonce and v8.5
timestamps alone do not provide such a guarantee.

Existing fork incidents remain under permanent quarantine and all
seven external GO-13 release blockers remain active.
