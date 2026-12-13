# PALACO RIO VisitCard v8.4 — Independent Retention Challenge

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, key activation,
production deployment, public-site change, or issuance.

## Evidence verification

1. Revalidate the v7.3–v8.2 evidence chain and v8.3 retention ledger
   against externally pinned high-water sequence/head.
2. Require an independently sourced, unpredictable 256-bit challenge nonce
   encoded as 64 hex digits. The verifier rejects empty and all-zero
   nonces; *entropy quality and independent issuance remain external*.
3. Bind a bounded byte-range challenge (offset/length, up to 4096 bytes)
   to a specific transfer ID, source head and frozen snapshot SHA-256.
4. Require TWO separately signed Ed25519 responses over the same nonce,
   exact byte-range SHA-256, source head, snapshot hash and transfer ID.
   Reject forged, repeated, incomplete and inconsistent responses.
5. Canonically pin the challenge and both signed responses to a separately
   retained SHA-256 custody digest.
6. Persist challenge evidence in an append-only SQLite ledger with
   unique nonces, prior-head SHA-256 binding and independently pinned
   compare-and-swap sequence/head. Verify the complete ledger on
   each append and read-only inspection.
7. Emit RECORDED_QUARANTINED_GO13_HOLD. Never authorize execution,
   release, incident clearance or modifications to the original archive.

## Important limits

A valid signed response is a sample-based, short-term possession claim,
not a cryptographic proof that a physically separate recipient retained
the complete archive, that the signer calculated the digest locally,
or that the bytes will still be present later. A malicious recipient
could receive the byte range from another party at response time.
Production assurance requires challenge issuance by an independent
operator, fresh unpredictable nonces and deadlines, verified
read-after-write from physically independent storage, and sustained
off-host retention monitoring.

The current append-only verifier checks existing challenge records
against the supplied frozen snapshot. Multiple distinct source
snapshots require a future per-snapshot custody scheme rather than
reusing a ledger under a changed snapshot pin. Real remote custody,
public transparency and independent clock services are not provided.

SQLite triggers do not protect against privileged database operators;
an independently retained, current end-anchor remains essential.
No result weakens GO-13 or the original fork quarantine.
