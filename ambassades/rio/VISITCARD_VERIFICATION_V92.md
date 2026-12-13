# PALACO RIO VisitCard v9.2 — Offline RFC 3161 Verification Gateway

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, production
deployment, public website update or authorization change.

## Two cryptographic verification passes

This stage adds a bounded offline OpenSSL-based verification gate. A
supplied RFC 3161 **response** (DER TSR) is checked twice using
`openssl ts -verify` and an explicitly pinned trust store.

1. **Request binding:** verify the signed TSA response against the
   original DER timestamp request, including the original nonce,
   imprint and algorithm identifier, under the explicitly supplied
   TSA trust root, signer/intermediate chain and CRL checking.
2. **Evidence binding:** independently verify the SAME response
   against the exact evidence bytes, rejecting an unrelated message
   imprint even if a separate request can be verified.
3. **Trust anchoring:** require the independently supplied SHA-256
   fingerprint of the TSA root DER certificate and exact SHA-256 pins
   for the submitted chain, CRL bundle, original request and response.
4. **No silent revocation bypass:** require separately pinned nonempty
   parseable CRLs and ask OpenSSL to enforce `-crl_check_all`.
   Missing or incomplete CRLs, absent chains or expired certificates
   must cause verification failure under OpenSSL's trust validation.
5. **No implicit network calls:** all material is supplied in memory,
   written into a temporary local sandbox and checked using a
   bounded, argument-list subprocess. No shell is executed; all
   temporary files are cleaned up. A missing executable, failed
   verification or timeout returns DENY.
6. **Keep the RIO trust chain:** the existing v9.1 independent Merkle
   publication-log checkpoint verification must pass before any TSA
   evidence can be admitted.
7. **Never authorize execution:** a valid response is informational
   only and retains the original incident quarantine.

## Verification coverage and limitations

OpenSSL is a separate cryptographic dependency, not an internally
implemented RFC 3161 parser. The request-based pass is intended to
check the nonce; the exact-data pass independently checks the evidence
imprint. The verifier does not issue timestamp requests or contact
external TSA endpoints.

A certificate fingerprint pin alone does not establish that the root
belongs to a legitimately governed independent TSA. The administrator
must verify the external authority, certificate policy and key custody.

CRL availability, issuer validation, freshness and offline validity
depend on the **provided** CRLs and OpenSSL's X.509 validation at
verification time. Historical certificate validity at the timestamp's
`genTime`, revocation events occurring after signing, long-term
validation evidence, TSA policy-specific constraints and independent
time-source traceability require additional engineering. The module
must not be described as fully certified archival timestamp evidence.

The regression suite includes mocked OpenSSL success for *dispatch
and error handling only*. Such tests are NOT proof of a real TSA
signature; separately provisioned real RFC 3161 request/response
fixtures and trusted CRLs are necessary for an integration PASS.

References:
- https://docs.openssl.org/3.2/man1/openssl-ts/
- https://docs.openssl.org/3.0/man1/openssl-verification-options/
