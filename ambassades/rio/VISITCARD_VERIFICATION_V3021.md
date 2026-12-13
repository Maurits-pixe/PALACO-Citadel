# RIO VisitCard v30.2.1 — CI stability and recovery integrity

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

At v30.2, push run 49054107127 executed 4758 tests in 281.896 seconds,
one failure and no errors or skips. PR run 49054113783 passed all 4758
tests in 161.217 seconds. The failure occurred at the FIRST recovery
assertion of the older v1.8 idempotence integration test: PENDING rather
than ACKNOWLEDGED. It did not reach the second assertion. A transport
timeout under runner load is a plausible hypothesis, not a confirmed
root cause. PENDING is the correct conservative response when transport
or signed-head verification is indeterminate.

Only the initial real loopback publication in that test now uses the
existing supported ten-second timeout. The default remains two seconds
everywhere else and no production code, freshness window or signature
rule changes. No retry, skip, test filtering or workflow change. The
second invocation must return the durable ACK locally with no network
calls, explicitly asserted. Two deterministic regressions separately
assert indeterminate head and indeterminate delivery remain PENDING,
no publication on unknown head, exactly one submission on ambiguous
delivery, and release of the recovery claim.

The transport mocks isolate recovery orchestration; they do not prove
network timing or the actual cause of the earlier failure. Full CI
must pass on the repair commit before architectural expansion. No
operational authorization is granted.
