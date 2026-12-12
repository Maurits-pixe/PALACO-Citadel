# RIO VisitCard v28.3 — Bounded Streaming Proof Verification

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

Before the complete v28.2 verification, the new read-only entry point
checks current receipt/checkpoint/custody histories and separately supplied
retained history and observer heads. Exact JSON types, string keys, finite
numbers, maximum depth 32, 200000 nodes per budget, 8192 members per
container, 65536 characters per string, and 4096 bits per integer are
required. Cycles fail at the depth limit. The canonical JSON encoder
streams chunks into an exact UTF-8 byte counter without joining the
encoded record. Each of the two evidence groups has its own existing
2 MiB aggregate record-byte budget (array delimiters are not counted).
The 128-prefix ceiling is unchanged. Large strings are rejected before
encoding; repeated shared references count toward the node budget each time.

This is a preflight over already-materialized Python objects, not a
streaming input parser, process RSS limit or global upstream configuration
budget. Deeper upstream configuration and key rosters remain governed by
their own existing validators. v28.2 and earlier verifiers may still
allocate complete canonical encodings, and no concurrent input mutation
is supported. Existing canonical commitments and signatures are unchanged.
The new entry point is not installed in the production runtime.

Regressions cover exact Unicode byte accounting, limits, cycles, unsupported
JSON values, early refusal before the cryptographic verifier, genuine
synthetic signed historical divergence and read-only transaction cleanup.
The v27.8 source verifier remains isolated in the inherited fixture.
External trust, operator independence, archival durability and production
scale remain unverified. Larger histories require a separate validated
capacity change. No execution permission follows from a positive result.
