# RIO VisitCard v31.5 — Authenticated External Receipt Retrieval

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

Verify current v31.4 publication history and independently supplied
head/count/prefix/receipt anchors before any network operation. Require
two separately pinned archive identities, distinct hostnames, public
numeric IPv4 addresses, TLS SPKI hashes and Ed25519 public keys. Route
configuration digest is independently supplied. Direct numeric socket
connection avoids DNS rebinding and proxy discovery. Default CA and
hostname verification, TLS 1.2 minimum, exact SPKI check before request.
One GET per endpoint, fixed receipt digest path, no redirects, retries,
credentials or evidence body upload. Require exact HTTP 200, JSON MIME,
single bounded content-length, no transfer or content encoding.
Each endpoint must return the exact previously verified signed receipt
plus an Ed25519 signature over a fresh 256-bit challenge, archive identity,
federation, route digest, publication head, bundle and receipt digests.
Both results required; reverify local history after network I/O without
holding a database transaction across transport. No automatic release.

The configured routes and roster must be independently authenticated by
the caller. No real external endpoints, services or trust pins configured;
tests use synthetic signed responses and mock socket/TLS interactions,
not live network. Socket timeout is per operation, not a hard aggregate
wall-clock deadline. No IPv6, DNS, mTLS, persistent retrieval receipt,
external publication or remote retention guarantee. A signed challenge
proves a response from the key holder, not independent physical custody
or trusted wall-clock time. No guarantee against coordinated rollback,
operator collusion or a compromised endpoint. No merge or deployment.
