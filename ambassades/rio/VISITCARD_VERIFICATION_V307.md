# RIO VisitCard v30.7 — Independent Rotation Ledger & Historical Recovery Checkpoints

GO-13: DRAFT / HOLD / DENY. Stacked draft only.

A separately pinned Ed25519 witness pair signs the complete sorted set of
incident, rotated package, proof and original lifecycle checkpoint digests.
Previous externally authenticated entries must remain. Exact local count
and row verification detect missing/extra records. Current v30.5 ledger
is fully audited first. Each historical checkpoint selects an exact prefix
of current signed lifecycle events, reconstructed with original ciphertext
and receipts in private in-memory SQLite. Full v30.6 replay checks historical
active key, old and new ciphertext, independent recovery signatures, and
original receipt. A later key generation need not invalidate old evidence.
No live database restore or key persistence. Audit detects duplicate
(key fingerprint, nonce) pairs across original and rotated packages.

Fixed recovery and checkpoint witness rosters; the new checkpoint witness
pair is disjoint from recovery, custody and archive pairs, not independently
checked against every historical tenant role. The v30.6 recovery pair
retains its own historical role checks. Caller must retain authenticated
current and historical checkpoint bytes, all original and rotated keys and
externally authenticated current/prior set pins. No external publication,
actual operator independence, key destruction, lost-key recovery or protection
against coordinated local/external rollback. Read-only, no writer changes.
64 rotations and 64 MiB total rotation ciphertext/proofs; repeated prefix
replay can be expensive and is not benchmarked at federation scale.
Historical verification is not authorization or production release.
