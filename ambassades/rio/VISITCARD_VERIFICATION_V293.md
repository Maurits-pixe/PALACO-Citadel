# RIO VisitCard v29.3 — Independent Emergency Witness Recovery

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

Preserves v29.2 cooperative rotation wire formats and succession pins.
Emergency events replace the outgoing publisher signatures with two
separately provisioned recovery witness signatures; two incoming publisher
signatures are still mandatory. Distinct domains bind the identical
subject, including recovery roster digest, permanent retirement, declared
KEY_LOSS or KEY_COMPROMISE reason, genesis, generation, preceding receipt,
preceding rotation and effective publication index. The old roster is
retired permanently within the verified history. All recovery identities
and keys are reserved against current and historical publisher reuse,
checkpoint witness reuse and producer key reuse. Recovery keys must match
an independently provisioned fixed roster pin.

The externally pinned publication prefix must cover every emergency's
predecessor and the externally pinned rotation prefix must cover its
previous generation. Exact full history and succession pins remain
mandatory, along with complete journal and historical checkpoint replay.
An emergency declaration is not proof of compromise, a trusted timestamp
or a legal/organizational governance approval. Previously compromised
signatures are not retrospectively invalidated by this prospective
retirement protocol. No automatic recovery or key activation; no external
service, witness enrollment, governance roster rotation or write gate.
The earlier v29.2 bounds (64 publications, 63 rotations, 16 KiB rotation
bytes) are unchanged. Rollback of external trust inputs together with
local storage is not detected. Stable caller rosters and a dedicated
trusted SQLite connection are required. No verdict grants authority.
Tests use real synthetic Ed25519 signatures; independent operators and
production scale are not established.
