# RIO VisitCard v31.8 — Constitutional Challenge Cancellation & Durable Recovery

GO-13: DRAFT / HOLD / DENY. Extends the v31.7 table and entry wire format.

Alternating ISSUE and terminal CONSUME/CANCEL events. A cancellation
requires both original issuer and a distinct independently pinned
cancellation witness pair, four Ed25519 signatures in separate domains.
Bind exact pending issue hash, both challenges, federation, predecessor,
sequence and observed publication head/count. Reasons NETWORK_INTERRUPTED,
OPERATOR_ABORT or PUBLICATION_ADVANCED (the latter requires strictly
advanced verified publication count). A reason is a signed claim, not
proof that an operator abort or network failure actually occurred.
Cancellation atomically appends to the existing chain; cancelled
challenges stay in the historical uniqueness set. Reissue for the same
publication permitted only after cancellation, never after consumption.
Observed publication count is a monotonic floor. Old signed responses
cannot consume a different issue. New checkpoint separately binds
cancelled/consumed counts and cancellation roster; external prefix
required. Existing ISSUE/CONSUME history can be read unchanged.

Fixed rosters; max 128 total events, cancellations consume capacity.
A pending issue can be cancelled even when publication advances.
No automatic retry, real external service, trusted issuance time,
actual operator independence or external checkpoint publication.
The old v31.7 reader rejects CANCEL records but legacy writers remain
available before cancellation; no deployment-level writer gate.
Caller independently authenticates all anchors. Existing subprocess
timeout behavior reused; no real-time guarantee or live network test.
No merge, deployment, actual key changes or release authorization.
