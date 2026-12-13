# RIO VisitCard v28.2 — Incremental Historical Proof Verification

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

The v28.1 historical subject loop repeatedly hashes every canonical receipt
and checkpoint prefix. v28.2 keeps two SHA-256 states for the exact canonical
JSON array byte streams. Each item is encoded once per prefix helper, with
a comma between records; a copy of the running state receives the closing
bracket for each prefix commitment. Terminal record digests remain separate.
This is the same SHA-256 over the same bytes, not a new Merkle format or
hash-of-hashes protocol. Existing signatures, pins and schemas are unchanged.

The candidate repeats all v28.1 subject binding rules, including identity,
exact sequence, checkpoint digest and common fields. It compares exact
canonical observer payloads and still requires full v28.0/v27.8 verification.
The historical subject reconstruction alone has linear serialized-byte work
rather than quadratic repeated-prefix work; the complete upstream chain is
not claimed linear. A differential test compares the exact original builder
and v28.1 decisions, and an operation-count test measures serialization
calls in the prefix helper, not wall-clock throughput. Source limits stay
128 prefixes (or the existing lower bound) and 2 MiB. The candidate does
not increase those limits or change the runtime entry point.

Unit tests exercise genuine synthetic historical observer signatures with
the existing v27.8 current-source verification isolated by the v28.1 test
fixture. External operator independence, trustworthy pins, actual archival
durability and production scale remain unverified. No authority follows
from the informational positive verdict.
