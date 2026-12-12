# RIO VisitCard v29.8 — Federated Membership Registry & Global Uniqueness

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

Replay a complete immutable tuple of signed canonical ENROLL/REVOKE events.
Each event embeds the original v29.7 signed membership and binds federation
identity, sequence, previous event digest, action and both fixed rosters.
Require externally provisioned exact count/head and minimum count/trusted
prefix head. Both federation and separate registry witness pairs must
verify. Every active Citadel ID is globally unique within this anchored
registry, even across Mundos. Producer and registry identities and exact
membership digests cannot ever be re-enrolled after retirement; a Citadel
slot can be reassigned only after explicit matching revocation and with
fresh producer/registry identities. No fixed five-Citadels-per-Mundo rule
is imposed. Local readiness must be an exact active membership and pass
the complete v29.7 verifier in a single read transaction. Registry keys
are checked against local historical roles and producer keys.

Bound: 22220 active Citadels, 44440 historical events, 8192 bytes per
event, 128 MiB aggregate wire bytes. These are design limits, not tested
throughput or a proven ability to support all slots simultaneously under
arbitrary event sizes. Replay is linear in event count with bounded
sets; cryptographic cost remains unbenchmarked. No rollover, distributed
consensus, external anchor publishing, global split-view detection or
proof of organizational independence. Cross-tenant historical key
separation beyond the verified local tenant is not established.
External pins must be authenticated and fresh; simultaneous rollback of
registry and anchors is not detected. No wall-clock expiry, actual
enrollment, routing, writer gate or production changes. No verdict
grants execution authority.
