# RIO VisitCard v31.1 — Unified Constitutional Readiness & Independent Governance Audit

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

A read-only audit first performs the complete v31.0 verification, including
the original encrypted archive ledger, rotation proofs, emergency recovery
and authority successions. Then it checks every top-level and historical
recovery/authority roster plus a separate audit witness pair against every
captured original archive's historical tenant roles and producer key
fingerprints, including unused incoming rosters. Both names and public
keys must be distinct across the audit-layer roles. No key persistence.

The exact derived report binds all current and minimum external anchors,
counts, current and genesis roster pins, checkpoint hashes and fixed
unresolved release prerequisites. Two independent audit witnesses sign
the exact report under a distinct domain; the caller must independently
authenticate the audit roster and report hash. A forged success flag,
changed anchor, or missing blocker is refused. Report verification is
historical only; no positive operational authorization can be returned.
prepare returns the unsigned derived report; inspect verifies the signed
report in a read transaction; verify_in_transaction leaves transaction
ownership to its caller. No audit record is persisted.

Bounded private reconstruction uses v28.5 stable-producer two-pass
capture; matching captures cannot prove atomicity against arbitrary
concurrent changes. Inherited capture and archive limits may refuse
large valid evidence. Historical role separation is only within the
captured original evidence, not proof of actual independent operators
or unseen tenant roles. Fixed blockers describe what this audit cannot
establish, not a live external compliance determination. No external
anchor retrieval, time oracle, production key manager, runtime writer
gate, federation-scale recovery certification or release authorization.
No actual deployment or merge. Synthetic test keys only.
