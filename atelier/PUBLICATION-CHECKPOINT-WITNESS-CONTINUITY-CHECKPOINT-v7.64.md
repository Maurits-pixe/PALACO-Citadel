# Het Atelier v7.64 — Independent Publication Witness Continuity Checkpoint

**GO-13: DRAFT / HOLD / DENY.** This is a read-only verifier, not a publisher, transfer engine, root activator, merge authorization or credential issuer.

## Contract
`github-publication-checkpoint-witness-continuity-checkpoint.cjs` requires one independently signed, domain-separated Ed25519 checkpoint over the **exact original canonical bytes** of the complete v7.63 publication checkpoint witness history. The verifier rechecks the full v7.63 witness-continuity ledger, each signed v7.62 witness, the v7.61 signed checkpoint, v7.60 publication receipts and all earlier signed evidence.

Signed fields bind the complete witness history SHA-256, sequence/head, historic nonzero floor sequence/head, latest v7.60 publication-history sequence/head, older witness and receipt-history sequence/head, latest publication digest, witness observation count, checkpoint ID, signer ID, canonical timestamp and immutable HOLD/DENY-only fields. A separately supplied exact latest v7.63 head must match after full re-verification.

Fail-closed checks cover forged authorization, mutated original evidence, signed-field mismatch, invalid Ed25519 signature or pinned SPKI, past signer key/declared operator-domain overlap, replayed checkpoint ID, divergent externally supplied minimum/current pins, noncanonical signed envelope and stale/future timestamp.

Five additional regression scenarios were added to the existing mandatory Atelier DRAFT test suite.

## Evidence limitations
Caller-supplied anchors, keys and replay registries do not independently establish external publication, real organizational separation, trusted time, current key revocation, actual third-party custody or durable replay tracking. Every verified outcome remains `decision:HOLD`, `publication:DENY`, `release_approved:false`, `evidence_usable:false` and `remote_custody_proven:false`. GitHub CI success never overrides GO-13.
