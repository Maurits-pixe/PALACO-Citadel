# RIO VisitCard v28.1 — Historical Custody Source Replay

GO-13: DRAFT / HOLD / DENY. No merge, deployment, issuance or public-site change.

The v28.0 verifier rechecks historical observer signatures and independently
pinned custody history, then v27.8 checks the current source head. That alone
does not recompute the claims of each historical pair from the actual source
prefixes. Two validly signed historical observers can agree on a false claim.

The new read-only candidate first bounds history counts and cumulative
canonical source bytes, requires the complete v28.0 verdict, and recomputes
both v27.8 subjects for every generation from the authenticated publication
and checkpoint prefixes. It compares exact canonical payload bytes, not
Python's loose bool/int equality. Any difference refuses the whole replay.
The dedicated entry point returns informational HOLD only and never authorizes
execution. Older entry points remain unchanged; this is not runtime migration.

The deliberately conservative candidate bounds are 128 prefixes (or the
existing lower record limit) and 2 MiB cumulative canonical bytes across
receipt, checkpoint and custody histories. Repeated prefix hashing is
quadratic in count, so larger histories fail closed; this is not a general
input memory limit or a scale benchmark. Stable caller-owned input objects
and a dedicated read transaction remain necessary.

Tests use actual synthetic Ed25519 observer signatures and actual v28.0
verification, isolating only the existing v27.8 current-source verifier.
They do not prove external operator independence, publication durability or
authentic external trust pins. All production blockers remain open.
