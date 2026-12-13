# RIO VisitCard v30.9 — Independent Emergency Recovery Authority

GO-13: DRAFT / HOLD / DENY. Candidate stacked draft only.

Preserve the v30.8 normal dual-signed succession wire format and chain.
Add a fixed separately pinned constitutional emergency authority pair
and incoming recovery pair. Separate signature domains bind the exact
federation, lifecycle boundary, previous succession, cumulative retired
fingerprints, new roster, reason (KEY_LOSS or KEY_COMPROMISE), permanent
revocation, and complete pre-emergency rotation set digest/count.
The outgoing recovery pair is not needed for this emergency transition.

Every current historical rotation entry with signed lifecycle count
below an emergency boundary must belong to the externally authenticated
prior rotation set. The exact filtered set is signed by both emergency
and incoming witnesses. This prevents adding unanchored backdated
proofs relative to retained authentic external anchors. Require trusted
lifecycle prefix through the preceding event and trusted succession
prefix covering all predecessor transitions. All recovery generations,
authority, archive, custody and checkpoint pairs are disjoint by name
and public key. The new checkpoint binds the authority roster pin.
Every original historical proof still undergoes full v30.6 replay.

The fixed authority is a trust assumption. No proof of actual loss or
compromise, actual time, operator independence, external incident record,
or authority succession. The authority pair is checked against top-level
roles and all recovery generations, not every historical tenant role.
Prior external set and succession anchors must be authentic and
independently retained; no actual external publication or freshness.
Previously anchored proofs remain historical claims, not operational
authorization. No actual key replacement, destruction or recovery of
lost AES keys. No production integration, deployment or merge.
