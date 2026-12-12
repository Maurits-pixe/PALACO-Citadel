# PALACO RIO VisitCard v9.4 — Authenticated RFC3161 genTime & CMS Signer Binding

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, production
deployment, public-site change, incident clearance or identity issuance.

## Evidence-validation order

1. Revalidate the v9.2 offline RFC 3161 response against the ORIGINAL
   timestamp request, its nonce, exact evidence bytes, pinned TSA root,
   issuer certificates and supplied CRLs.
2. Extract the RFC 3161 CMS token from the **same already verified**
   TimeStampResp using a bounded offline OpenSSL command.
3. Independently run OpenSSL CMS signature verification on the token,
   retrieving the actual CMS signer certificate. Reject multiple signer
   certificates, malformed CMS, failed signature verification and oversized
   output.
4. Calculate SHA-256 over DER of the extracted signer certificate.
   Compare to the independently pinned v9.3 TSA signer fingerprint.
   A certificate supplied by the caller is insufficient without matching
   the actual CMS signature certificate.
5. Decode the TimeStampResp with OpenSSL and parse exactly one `Time stamp:`
   field as an RFC 3161 `genTime` candidate, in UTC. Reject missing or
   ambiguous timestamp fields and non-GMT values.
6. Require equality to a separately retained exact UTC time pin and to
   the v9.3 historical generation-time claim. Supply the newly derived UTC
   timestamp to the v9.3 historical certificate-validity, issuer signature,
   CRL and dual-archivist checks.
7. Emit VERIFIED_AUTHENTICATED_GENTIME_INFORMATIONAL_GO13_HOLD only if
   the complete verification chain succeeds. Execution is always denied.

## Important limits and further requirements

This stage **adds authenticated binding and extraction**, but is not
evidence of a real TSA integration run. The regression suite uses test
certificates and mocked v9.2/v9.3 verification decisions. A real request
and response, trusted certificate chain and CRLs are still required for
an independently validated end-to-end cryptographic integration.

The OpenSSL CMS verification pass uses `-noverify` **only** for chain
verification; it still validates the CMS signature, while the separate
v9.2 `openssl ts -verify` passes verify the TSA trust chain and request
imprint. Both operations apply to the exact same response bytes.

The decoded `Time stamp:` field is text output from an external
OpenSSL binary. This design trusts the pinned OpenSSL runtime and the
previous cryptographic response verification; it is not an independently
implemented ASN.1 TSTInfo decoder. Differences in OpenSSL text formatting
are rejected rather than silently interpreted.

There is no connected remote TSA, certified historic revocation
publication, independent verification of the system OpenSSL binary's
supply chain, or authenticated off-host timestamp authority response log.

**GO-13 HOLD/DENY and the original fork quarantine remain unchanged.**
