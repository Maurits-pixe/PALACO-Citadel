# RIO VisitCard v28.6 — Immutable Producer Handoff

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

The candidate producer serializes two matching bounded v28.5 captures into
an immutable bytes object and returns its SHA-256 digest. The verifier
requires exact bytes and an independently supplied lowercase SHA-256 pin,
checks the pin before parsing, bounds structural nesting and token count,
and decodes a tagged JSON array format. Exact scalar/container types,
including bytes, signed float zero and reserved sets, survive the handoff.
Duplicate dictionary keys and set members are refused. Sets have canonical
ordering; dictionary insertion order is preserved. The decoded private
configuration is frozen again and reserialized for exact byte equality.
The complete v28.5 verification and earlier cryptographic checks remain
mandatory. Existing signed evidence formats are unchanged.

Limits: 16 MiB wire, depth 148, 1,600,016 counted structural/string tokens,
and all previous capture/evidence limits. These are conservative candidate
bounds, not a process memory cap or streaming parser. The producer may
allocate the serialization before checking its length. JSON parsing
materializes the bounded wire. Inputs must be stable during producer
capture: matching reads do not exclude ABA or identical torn reads.
Immutable bytes eliminate subsequent caller mutation, not producer error.

The verifier does not authenticate the pin channel, producer identity,
freshness, atomic producer state or actual archival durability. A caller
that obtains both a package and its expected pin from an untrusted source
has not established independent provenance. The positive verdict is
informational only. No runtime entry point is replaced.

Regressions cover tagged canonical roundtrip, duplicate entries,
noncanonical encodings, limits, immutable handoff, early pin refusal,
genuine synthetic signed historical divergence and read-only transaction
cleanup. The inherited fixture still isolates v27.8 source verification.
