# RIO VisitCard v30.4 — Encrypted Historical Archive & Portable Evidence Custody

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

New opt-in encrypted path: verify full v30.3 historical snapshot and seal,
then encrypt exact snapshot and seal under externally supplied random 32-byte
AES-256-GCM key and fresh random 12-byte nonce. Canonical authenticated header
binds federation, incident, snapshot, seal, archive roster and domain-separated
key digest. Binary bounded framing; package SHA-256 is externally pinned.
On import require exact expected pins, authenticate before replay, and replay
in the existing isolated historical verifier. A portable result is historical
only and needs no live database. Local record additionally verifies exact live
receipt and initial source rows, persists ciphertext atomically with readback,
rejects replacement, and permits identical retry after extension. No plaintext
archive table is written on this path. Existing plaintext archives and source
tables are NOT migrated, encrypted or erased.

Key must be high entropy, generated externally and independently retained;
never derive it from a password. Key fingerprint is not a secret. Header leaks
scope, identifiers and hashes; size leaks approximate evidence size. Key and
plaintext exist in process memory; no guaranteed zeroization, KMS integration,
key wrapping, rotation, recovery or verified independent operator custody.
Random nonce collision risk requires bounded usage per key; no cross-process
nonce registry. Reuse identical encrypted package on retry, not fresh encryption.
Archive limits remain 64 packages and 64 MiB total, inherited 16 MiB snapshot
and source limits. No global encrypted ledger continuity, external publication,
distributed capacity validation or privileged-deletion prevention. Existing
v30.3 ledger does not cover this separate table. No existing writer is changed.
No verdict authorizes execution.
