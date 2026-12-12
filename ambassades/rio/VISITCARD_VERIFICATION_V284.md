# RIO VisitCard v28.4 — Immutable Evidence Snapshot & Mutation Isolation

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

Before the full v28.3 verifier, capture the entire supplied keyword
configuration (excluding the SQLite connection) into a tagged tree of
immutable tuples and exact immutable scalar values. Reconstruct a private
configuration preserving the required dict/list/tuple/set/frozenset and
scalar types. No caller-owned mutable containers reach the lower verifier,
and repeated references are copied separately. No deepcopy hooks or
arbitrary subclasses are supported. Dict keys are exact strings; reserved
sets contain exact strings or bytes. Nonfinite numbers and invalid UTF-8
strings are refused.

Candidate capture limits: depth 48, 400000 nodes, 16 MiB aggregate scalar
bytes, 8192 members per container, 65536 characters per string, 65536 bytes
per bytes value, 4096 bits per integer. Scalar-byte accounting is not a
canonical serialization budget or process RSS limit. The earlier v28.3
evidence budgets and 128-prefix ceiling still apply in full.

The caller must keep inputs stable DURING capture; this is not an atomic
snapshot of concurrently mutating objects. After capture, the frozen tree
is immutable and the private reconstruction is isolated from caller
mutation. Lower verifier code and the dedicated SQLite connection must
remain trusted. The private reconstruction is intentionally mutable for
compatibility; this does not defend against malicious in-process verifier
code, database callbacks or mutation of module globals. No production
runtime entry point is replaced.

Regressions cover exact type preservation, immutable tree and alias
isolation, mutation after capture while the genuine v28.3 verifier runs,
invalid subclasses, nested configuration limits, signed historical
divergence and transaction cleanup. The inherited fixture uses genuine
synthetic historical observer signatures and isolates v27.8 source
verification. External pins, actual archival durability and organizational
independence remain unverified. A positive verdict is informational only.
