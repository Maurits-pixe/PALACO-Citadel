# RIO VisitCard v31.2 — Durable Governance Audit Ledger & Constitutional Blocker Registry

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

Record an exact signed v31.1 audit only after complete current evidence
verification under BEGIN IMMEDIATE. Persist only the signed report and
canonical public rotation manifests. Never store AES keys, private signing
keys or complete decrypted configurations. SHA-256 chain binds sequence,
predecessor, report and manifest. Independent expected head/count provide
CAS; exact last-entry retry is idempotent with current head. Append-only
triggers, bounded scan, full readback before commit. 64 reports maximum.

Historical records are checked against the fixed reviewer roster,
canonical report schema, immutable HOLD/DENY and blocker policy,
current verified lifecycle/authority/recovery prefixes, reconstructed
archive set and historical rotation manifests. Counts and minimum counts
cannot regress. Historical signatures and continuity do not constitute
full independent replay of original audit inputs or old checkpoint
envelopes; the full v31.1 audit is performed only for the current report.
A separate fixed Ed25519 checkpoint pair signs current head, count,
trusted prefix and latest audit hash; pair is checked against all
captured historical roles. Audit is read-only and requires authentic
external anchors. Historical report chain cannot delete blockers or
authorize a release. No external publication, trusted timestamp,
actual production authorization, operator-independence proof or
administrator-proof storage. No protection from coordinated rollback
of external anchors. No merge or deployment.
