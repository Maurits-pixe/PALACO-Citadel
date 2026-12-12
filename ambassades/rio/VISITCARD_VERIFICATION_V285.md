# RIO VisitCard v28.5 — Consistent Evidence Capture

GO-13: DRAFT / HOLD / DENY. No merge, production rollout or public-site change.

Before replay, perform two separate bounded v28.4 captures of the supplied
configuration. Compare frozen trees by exact type and value, including
signed floating-point zero, container tags and ordered dictionary entries.
Reserved set order is irrelevant. Iterator runtime failure or differing
captures refuse the request before the lower verifier is called. No retry
is automatic. A private reconstruction of the first matching capture
passes through the full v28.4 verifier and all preserved upstream checks.

This is observational consistency, NOT linearizable or atomic acquisition
of arbitrary mutable Python data. An ABA mutation, identical torn captures,
or mutation of trusted in-process code can evade this comparison. Stable
or cooperatively synchronized input during capture remains required.
The explicit ABA limitation test documents this boundary rather than
claiming it is solved. The keyword root is local; nested caller references
are the mutation surface. Capture limits remain those of v28.4 for each
pass; holding two frozen trees increases peak memory, and the complete
pipeline is not subject to a single global memory cap.

The inherited fixture signs synthetic observer claims with real Ed25519
keys and isolates v27.8 source verification. Tests inject deterministic
mutations between captures (not a threaded stress test), compare exact
typed values, preserve historical divergence refusal and check the read-only
transaction boundary. External trust and operator independence remain
unverified. No production runtime entry point is replaced. No positive
result authorizes execution.

Next candidate: immutable producer handoff with an independently pinned
complete serialized snapshot, rather than trying to infer atomicity from
repeated observations of mutable inputs.
