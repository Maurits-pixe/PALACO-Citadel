# PALACO RIO VisitCard v9.5 — Real Offline RFC 3161 Integration Fixtures

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge,
public-site change, activation of identity rights or trust-root promotion.

## Genuine cryptographic integration testing

The v9.5 Python unittest module creates a **fresh temporary local test
CA** and TSA signer, RSA-2048 private keys, a signed X.509 CRL and an
OpenSSL timestamp-service configuration. With the system OpenSSL binary
it generates a nonce-bearing `ts -query` request and a real DER
`TimeStampResp` signed by the ephemeral TSA.

The fixture then exercises the existing **unmocked** v9.2 OpenSSL
`ts -verify` operation against both the original request and the exact
source bytes, including CRL checks. It independently exercises v9.4's
real CMS signature verification, extracts the actual signer certificate,
compares its SHA-256 DER fingerprint and decodes the signed `genTime`
from OpenSSL. No remote TSA is contacted and no production key material
is persisted.

The regression suite also covers tampered evidence bytes, a different
request and nonce, a corrupted response, wrong trust anchor, CMS signer
pin mismatch, malformed token, and a **freshly issuer-signed CRL that
revokes the exact fixture TSA signer**.

## OpenSSL genTime parser correction

An offline smoke fixture identified that OpenSSL 3.x commonly displays
its time in the form `Dec  5 06:49:57 2026 GMT` (month, day, time,
year), rather than the earlier assumed `Dec 5, 2026 06:49:57 GMT`.
The v9.4 parser now recognizes both strictly defined UTC forms and
rejects ambiguous or multiple time lines. No date is taken from
unauthenticated caller-supplied response text.

## Assurance limitations

The fixture uses ephemeral locally generated root and signer keys.
A cryptographic PASS demonstrates that the verification code can
handle **real, locally signed RFC 3161 data** under the test trust
root. It does NOT prove independent public TSA custody or certified
legal/archival timestamp validity.

The fixture directly exercises the actual v9.2 OpenSSL verification
operations and the actual v9.4 token extraction, CMS and genTime path.
The entire upstream v7.3–v9.1 PALACO evidence chain and the separate
v9.3 custodian governance checks are not part of this fixture's
end-to-end success criterion, and require their own already defined
tests. No claim is made of public TSA certification.

The tests require Python 3.12+, cryptography and OpenSSL 3.x on the CI
runner. A missing OpenSSL binary is a test FAILURE, not a skipped test.

All tests are offline, use temporary directories, and never write
keys or credentials into the repository or GitHub Actions artifacts.

A passing integration test is **informational only**. All GO-13
authorization and historic incident quarantine controls remain
**DRAFT / HOLD / DENY**.
