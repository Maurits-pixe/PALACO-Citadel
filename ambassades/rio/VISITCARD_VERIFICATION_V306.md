# RIO VisitCard v30.6 — Constitutional Key Rotation & Independent Recovery Protocol

GO-13: DRAFT / HOLD / DENY. Candidate stacked draft only.

Verify the complete v30.5 original ledger and its signed checkpoint.
Require a retired original key and a distinct currently active new key.
Authenticate and replay both v30.4 packages with identical original
snapshot/seal pins, exact historical rows and attestation, and surviving
local receipt. A separate pinned recovery witness pair signs both package
and key identities, the original ledger head/checkpoint/set and attestation.
Reject recovery key/name reuse with archive, custody and historical local
roles and producer keys. The original ciphertext remains unchanged.
Record a single additional immutable candidate per incident under
BEGIN IMMEDIATE, exact readback, idempotent retry, no overwriting.
Check new nonce against original ledger packages and uniqueness among
locally inserted candidates. Limit 64 candidates, 64 MiB total.

No full recovery ledger, no automatic promotion of a new ciphertext,
no destruction of the original key, no external key management or
actual recovery from lost old keys. Both original and new keys are
required; this is a planned re-encryption verification protocol, not
compromise remediation or proof of actual independent operators.
The same externally pinned source ledger configuration must remain
available for replay; later lifecycle changes require a separate
historical rotation ledger. Local uniqueness is not global nonce
protection. Existing v30.4 writer remains unchanged. No execution
permission, deployment, actual release or capacity certification.
