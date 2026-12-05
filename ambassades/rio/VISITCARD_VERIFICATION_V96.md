# PALACO RIO VisitCard v9.6 — Independent TSA Evidence Archive & Long-Term Continuity

**GO-13: DRAFT / HOLD / DENY.** No merge, key activation, public-site
change, production rollout or release-authority escalation.

## Implemented offline archival verification

v9.6 adds a bounded, deterministic, **byte-exact** evidence manifest.
Each record includes the original artifact name, exact byte length and
SHA-256 digest. Exactly nine evidence items are required:

1. Original nonce-bearing RFC 3161 request DER.
2. Signed RFC 3161 timestamp response DER.
3. Exact source evidence bytes stamped by the TSA.
4. Independently pinned TSA root certificate PEM.
5. The TSA signing certificate/intermediate chain PEM.
6. The v9.2 pinned CRL bundle PEM.
7. The v9.3 historical signer certificate PEM.
8. The v9.3 historical issuer certificate PEM.
9. The v9.3 historical CRL PEM.

The verifier cross-checks each archived artifact against the corresponding
original bytes already supplied to v9.2/v9.3, rather than accepting
producer-provided hashes as sufficient. It checks a separate SHA-256 pin
of the canonical manifest, the complete sequence of historical manifests,
and a Merkle root derived using the same domain-separated scheme as v9.1.

Append-only consistency is checked using an independently pinned **full
previous-history prefix**, count and Merkle head. Missing, changed or
truncated predecessor manifests are refused.

Two independently pinned Ed25519 archiving custodians sign exactly the
same archive-size, terminal Merkle root, predecessor count/head, current
manifest digest, TSA reply digest and verified generation time. The
verifier checks their distinct identities, signatures, timestamp windows
and a separately retained digest of the two-signature checkpoint bundle.
Custodian keys are kept distinct from v9.3 CRL custodians and Ed25519 TSA
signer/issuer keys.

**The complete v9.4 RFC 3161/CMS/genTime verification chain is called
again before any positive archival result is returned.** The archive
cannot elevate its own signed contents into trusted timestamp evidence
without that upstream cryptographic success.

## Validation scope

The new unittest module has 21 tests for exact archive binding, missing
or changed evidence, historical anti-fork and anti-rollback, incorrect
external pins, forged/duplicated custodian attestations, stale/future
checkpoints and upstream verifier refusal.

These unit tests mock the v9.4 result **only to isolate the archive
boundary**. Real offline OpenSSL TSA request/reply, CMS, trust-chain and
signed CRL regressions are supplied separately by v9.5.

## Explicit nonclaims

v9.6 is a *verifier of supplied and independently pinned evidence*, not
an operational independent external archive or a network transparency
service. A SHA-256 pin cannot establish who published data or whether
an off-host operator has preserved every historical observation.
Independent immutable storage, verified witness custody, periodic
external checkpoints, multi-party split-view detection and long-term
cryptographic renewal are still outside this prototype.

A successful v9.6 result is informational only and never changes
GO-13 DRAFT/HOLD/DENY or clears the PALACO incident quarantine.
