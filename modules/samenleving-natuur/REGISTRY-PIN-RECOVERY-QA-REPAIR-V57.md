# v57 recovery QA repair — DRAFT / HOLD / DENY

## Observed failure

The v54, v55 and v56 general CI workflows succeeded. Their extended browser QA workflows 49088808326, 49089435803 and 49089888222 all stopped at the v54 source abandonment fence suite with `SyntaxError: Identifier 'custody' has already been declared`. The PostgreSQL and isolated postmaster jobs succeeded. No v54 test cases executed in the failing suite; v55 and v56 suites were not reached in these workflows. The failure is a test-module parse error, not evidence that the underlying security controls passed or failed.

## Correction and validation design

Commit 087e5832f1e425aa11f937641b39f5a3dae90c8e renames only the later abandonment custody fixture and its three references to `abandonmentCustodyReceipt`. All ten v54, ten v55 and seven v56 test definitions are retained. A source-level declaration audit found no remaining duplicate top-level function/const names in these three files; this is not a substitute for Node parsing or execution.

Commit 914d794a0133f69753d83a3adafe8b5ee31bbad6 adds a separate Node 22 syntax preflight for registry-pin modules and regression files, and three independent recovery-suite matrix jobs with fail-fast disabled. The original extended QA steps remain intact. Each targeted suite must pass on the corrected commit, and the complete extended QA must pass before these versions can be considered validated. No test skipping, gate relaxation, or policy migration.

## Scope and remaining work

Prioritize this repair over the planned independent recovery witness succession protocol. The new external checkpoint floor and recovery witness succession implementation is deferred until the corrected baseline passes. No merge, deployment, production authorization or PALACO MONO changes. GO-13 remains DRAFT / HOLD / DENY.
