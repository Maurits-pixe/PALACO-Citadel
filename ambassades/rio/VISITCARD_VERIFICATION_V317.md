# RIO VisitCard v31.7 — Hard Network Deadline & Durable Challenge Issuance

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

A separate append-only ledger records alternating signed ISSUE and
CONSUME events. Two independent issuer keys sign exact publication,
route and archive roster pins, challenges, sequence and predecessor.
Generate random challenges before signing; admission checks exact
canonical signatures and all previous challenges. One pending issue
at a time; each publication count must strictly advance. Explicit
collect requires a current persisted issue and independently expected
head/count; no database transaction spans network I/O. Both responses
must match their assigned challenges and exact source receipt.
Consumption is a single atomic append with full history readback;
exact latest retry is idempotent. Independent checkpoint pair signs
head/count, minimum prefix, current publication and pending status.

Transport runs in a trusted local child interpreter with no shell.
One shared 15-second monotonic network budget; subprocess.run timeout
kills and waits for the child, then parent rejects late results.
Process creation, OS scheduling and kill/wait may exceed the budget;
not a real-time guarantee or bound on local cryptographic work.
Worker receives only route and public receipt/challenge pins, no DB
or private keys. Tests mock network and subprocess timeout; no real
endpoints or live process-kill integration test. Parent uses fixed
trusted routes; this is not a sandbox for arbitrary local execution.

No trusted wall-clock issuance time, proof of actual external custody,
or proof that imported signed responses came via the local transport.
One-time consumption is not one-time GET: explicit retry is possible
while pending; no automatic retry. A pending issue may strand if its
publication advances; no cancellation or reissue implemented. Fixed
rosters; existing v31.6 and earlier writer APIs remain unchanged.
External anchors must be authentic and independently retained. Local
storage is not administrator-proof. No external publication, release,
merge or deployment.
