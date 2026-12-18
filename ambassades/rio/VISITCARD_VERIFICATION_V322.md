# RIO VisitCard v32.2 — Constitutional Process Isolation & Authenticated Service Gateway

GO-13: DRAFT / HOLD / DENY. Linux-only local IPC candidate.

A one-request handler owns a connected AF_UNIX/SOCK_STREAM socket.
Kernel SO_PEERCRED must match configured UID/GID. Independent gateway
pair signs exact service/activation pins, current head/count, publication
head, service UID, permitted peer identity and requester roster.
A fresh 256-bit challenge binds each dual-Ed25519 request to that
policy. Canonical bounded length-prefixed frames (112 KiB maximum)
and a shared 10-second input/handshake IO budget, separate bounded
response send. No automatic retry. Only INSPECT and APPEND; APPEND
contains exact event and existing v32.0 permit bytes, never SQL,
filesystem paths, runtime config, private keys or caller connections.
The server owns trusted config and verifies the v32.1 ownership
attestation, v32.0 activation/history and all role separations before
dispatch. Runtime verifies and atomically writes event plus permit.
A stale head is refused. No operational authorization.

Tests use actual local socketpairs and a thread as server, synthetic
keys, real file-backed SQLite. No listener or separate deployed
process/account, daemon, socket filesystem provisioning, Windows
support, root/same-UID isolation, external publication or real external
archive service. SO_PEERCRED is connection-time identity, not proof
of who holds a transferred descriptor; signatures remain mandatory.
IO budget does not bound local replay or OS scheduling. If a response
is lost after commit, client must reconcile the ledger before retry;
no durable gateway session journal or signed server response yet.
Private directory ancestry and server config are trusted. Same-UID
and privileged administrative clients remain outside the boundary.
No deployment, merge or actual runtime activation.
