# RIO VisitCard v31.0 — Constitutional Emergency Authority Succession

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

A fixed, separately pinned governance pair and the incoming authority
pair sign each authority transition in separate domains. Planned, key
loss and compromise transitions do not require the outgoing authority
signature. Bind exact federation, lifecycle boundary and independently
anchored predecessor, previous authority envelope, outgoing and incoming
rosters, cumulative retired key fingerprints, and exact recovery chain
prefix/count before the boundary. All predecessor authority transitions
and prior recovery events must be covered by caller-authenticated minimum
prefixes. Up to 63 transitions. Historical authority is selected at the
effective lifecycle count of each emergency recovery transition; authority
changes at the same count precede recovery changes. The v30.9 emergency
wire and evidence freeze remain intact. Current checkpoint binds full
authority chain and terminal roster, governance roster, and all prior
rotation/recovery anchors. All authority generations, governance and
recovery generations are disjoint from one another and fixed top-level
roles by name and raw key. Every historical rotation undergoes full
v30.6 replay. No production writes or key changes.

Governance is the terminal trust assumption, not a proven independent
organization. No proof of compromise, trusted time, actual destruction,
or external publication. Separation checks for authority/governance
are top-level, not every historical tenant role. Caller must retain
authentic external anchors and historical keys. No protection from
coordinated rollback of all anchors or total governance compromise.
No actual lost AES key recovery, runtime write gating, capacity
certification, deployment or authorization. Synthetic test keys only.
