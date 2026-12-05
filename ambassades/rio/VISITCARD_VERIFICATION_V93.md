# PALACO RIO VisitCard v9.3 — Historical TSA Certificate & CRL Continuity

**GO-13: DRAFT / HOLD / DENY.** No release, merge, production rollout,
key activation, website publication, or identity issuance.

## New checks

1. Revalidate the v9.2 offline RFC 3161 response and original-request
   binding (including cryptographic message imprint and nonce checks).
2. Require externally pinned SHA-256 DER fingerprints for a specific TSA
   signing certificate and its issuer, and for the issuer-signed CRL.
   Cross-check the CA root with the pinned v9.2 TSA root.
3. Independently validate the X.509 signer-to-issuer and issuer-to-root
   certificate signature chain, require a CA BasicConstraints issuer,
   and require signer, issuer and root validity at the separately
   supplied, timezone-aware historical generation instant.
4. Require the TSA signer to carry a **critical and exclusive**
   id-kp-timeStamping extended key usage and Digital Signature key usage.
5. Verify the supplied CRL's issuer and cryptographic signature using
   the exact pinned issuer public key. Ensure CRL validity covers the
   current verification instant and compare its PEM bytes against the
   CRL material given to the existing v9.2 OpenSSL verifier.
6. Reject a TSA signer revoked at or before the claimed historical
   generation instant. Later revocation does not automatically erase
   a historically valid signer, provided the other trust conditions hold.
7. Require two independently keyed Ed25519 archive custodians to sign
   the same domain-separated claim covering the exact RFC 3161 reply
   digest, TSA signer and issuer fingerprints, CRL fingerprint,
   claimed generation time, and mandatory HOLD. Bind both signatures
   to an independently pinned custody-bundle SHA-256 digest.
8. No verified certificate or custody claim authorizes execution,
   release, incident clearance or an update to GO-13.

## Assurance boundaries — important

**v9.3 does NOT independently extract the genTime from the verified
DER RFC 3161 TimeStampToken.** Its historical validity comparison uses
the explicitly supplied claimed time, signed by the archive custodians.
The association between this claimed instant and the token's actual
signed genTime is not yet a cryptographic proof. That exact binding is
required before production or certified long-term validation.

The CRL checks verify a genuine issuer signature and valid snapshot
**at the time of this check**, but a current CRL by itself cannot prove
that no historic revocation was suppressed or that past CRL snapshots
were published continuously. Supporting historical OCSP/CRL records,
their issuer signatures, publication histories and independently
certified timestamps are needed for long-term assurance.

Current code also does not prove that the provided TSA signer
certificate is the exact SignerInfo certificate used by the CMS
signature inside the RFC 3161 token. That binding needs a separate
validated CMS signer identity check.

The unit tests use real X.509 certificates, signatures and signed CRLs
generated with the Python cryptography library. **Positive unit
tests mock the v9.2 OpenSSL decision** and therefore are NOT a
passing end-to-end integration test with real TSA tokens, public roots
or live CRL services.

Success is informational and GO-13 remains DRAFT/HOLD/DENY.
