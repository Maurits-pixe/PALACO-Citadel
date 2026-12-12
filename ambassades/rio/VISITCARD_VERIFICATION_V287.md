# RIO VisitCard v28.7 — Authenticated Producer Identity & Signed Evidence Handoff

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

The candidate verifies an Ed25519 signature over a domain-separated canonical
statement binding producer ID, registry identity, package SHA-256, policy
SHA-256, exact expected sequence and preceding package SHA-256. The caller
provides immutable bytes and independently trusted expected pins, identity,
sequence, predecessor and minimum policy revision. A bounded canonical policy
binds the producer and scope to the raw public key SHA-256, revision and ACTIVE
or REVOKED state. A revoked key is refused even when the signature is valid.
The actual decoded v28.6 package identity must match the signed scope. The
full v28.6 and earlier cryptographic verification remains mandatory.

The policy is capped at 2048 bytes, handoff at the existing 16 MiB, and
sequence/revision at positive safe integers. Genesis uses the zero predecessor
only. The verifier reconstructs the exact signed statement from caller-held
expectations; it does not trust a statement supplied by the producer.
The v28.6 decoder is invoked again by the lower verifier; this is intentionally
conservative, not a performance optimization.

This is authentication relative to externally provisioned trust inputs, not
identity enrollment, proof of external pin independence or a signed policy
succession ledger. A caller selecting a different policy pin can select a
different key/state; no irreversible revocation history is established.
Old sequence/predecessor signatures fail under advanced caller expectations,
but repeated verification with the same expectations is read-only and can
pass. No durable consumption or autonomous high-water advancement is claimed.
Freshness, external archival durability and operator independence remain
unverified. The new entry point is not installed into production.

Regressions exercise genuine synthetic producer Ed25519 signatures, revoked
keys, stale revisions and sequences, wrong scope, key and predecessor,
canonical policy bytes, exact package binding, historical divergence and
read-only transaction cleanup. The inherited fixture still isolates v27.8
current-source verification. No positive verdict authorizes execution.
