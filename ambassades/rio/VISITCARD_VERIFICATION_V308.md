# RIO VisitCard v30.8 — Federated Recovery Witness Succession & Permanent Revocation

GO-13: DRAFT / HOLD / DENY. Stacked draft only.

Extend v30.7 historical rotation ledger replay with a bounded succession
chain of up to 63 recovery roster transitions. Both outgoing and incoming
Ed25519 pairs sign the same canonical subject in separate domains. Bind
generation, federation, exact prior lifecycle prefix at the effective
count, prior succession envelope, old/new rosters and cumulative retired
key fingerprints. Effective counts strictly advance and must be covered
by the current independently pinned lifecycle prefix (effective count
minus one). The complete succession chain and independently pinned
historical succession prefix are checked. Names and raw public keys
cannot be reused across any generation or reserved top-level role.
The terminal roster pin and succession digest are bound into the new
rotation ledger checkpoint. Historic v30.6 proofs verify only against
the roster active at their original signed lifecycle checkpoint count.
Original v30.7 set format retained; new checkpoint domain required.

Retirement here is permanent within the supplied authenticated chain;
not evidence of actual key destruction or operator independence. No
emergency replacement when outgoing quorum is lost, no trustworthy
wall-clock ordering or prevention of backdated signatures by compromised
retired keys. Historical proof verification relies on externally retained
prior set pins; no proof of actual signature creation time. Incoming
rosters used in historical proofs receive v30.6 historical role checks;
unused rosters are checked against other recovery generations and fixed
top-level archive, custody and checkpoint pairs only. No external
publication, writer integration, key recovery or production capacity
certification. No execution permission. Tests use synthetic keys.
