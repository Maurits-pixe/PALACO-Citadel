# RIO VisitCard v30.5 — Encrypted Archive Ledger & Independent Key Custody

GO-13: DRAFT / HOLD / DENY. Candidate branch only while v30.4 CI is pending.

A fixed separate Ed25519 custody pair signs a hash-chained sequence of
ACTIVATE, BIND and RETIRE events. Exactly one key may be active at a time.
Previously activated key fingerprints may never be reactivated. Binding
requires the currently active key and unique incident/package identities.
Each binding includes exact package, snapshot, seal and incident digests.
Retired keys remain necessary for historical verification; retirement does
not destroy keys, retroactively invalidate evidence or re-encrypt ciphertext.

An externally pinned signed checkpoint commits to the complete derived
archive set, key-event head/count, trusted historical prefix and active
key fingerprint. Audit checks exact local encrypted archive and original
receipt counts and re-verifies every ciphertext using separately supplied
retained keys, v30.4 authenticated framing and full historical replay.
It compares the surviving v30.2 receipt, checks repeated nonce/key pairs
among audited packages, and never stores keys or plaintext. Read-only,
one local transaction, no modification to v30.4 writer. 64 archives,
64 MiB total ciphertext, 192 lifecycle events, 8192 bytes per event.
The inherited per-snapshot limits still apply.

The custody pair must differ from the archive pair; independence from
all other historical tenant roles is not proven by this new ledger.
Events attest a logical binding order, not actual time of encryption;
the legacy writer is not gated by this API. Retirement forbids new
bindings in this history, not real-world key use. No KMS, key wrapping,
key destruction, re-encryption, disaster recovery or external publication.
Keys must be externally authenticated, independently retained and high
entropy. No guarantee against simultaneous rollback of external anchors,
global nonce collision or compromised operators. No production capacity
validation or actual release. No verdict grants execution.
