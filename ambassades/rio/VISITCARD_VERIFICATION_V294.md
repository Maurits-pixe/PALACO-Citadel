# RIO VisitCard v29.4 — Constitutional Recovery Authority Succession

GO-13: DRAFT / HOLD / DENY. No merge or deployment.

A fixed independently pinned constitutional pair and two incoming recovery
keys must sign each recovery authority replacement under distinct domains.
The outgoing recovery keys have no veto, even for planned replacement.
The subject binds the declared reason, permanent retirement, scope,
genesis, authority generation, effective publication, prior receipt,
prior authority event and both rosters. Both historical and current
recovery keys are reserved against publisher, checkpoint, constitutional
and producer reuse. Authorities rotate before publisher events at the
same publication index. Historical emergency signatures use the recovery
roster active at that index. Independent full authority history, trusted
prefix and current roster pins are mandatory. The prior publication,
authority and publisher rotation prefixes must already be externally
anchored for authority replacement. The v29.3 publication and rotation
checks remain in place. Historical evidence formats are preserved.

Limits: 64 publications, at most 63 authority events and 63 publisher
rotations, 16384 bytes per event. No external enrollment, independent
operator proof, time-of-compromise proof or actual governance approval is
claimed. The constitutional pair remains a fixed root of trust; compromise
of both its keys requires a separate externally governed root recovery.
No retrospective invalidation, automatic activation, publication service,
write gate or protection against simultaneous rollback of local and
external trust inputs. The verifier is read-only and requires stable
caller rosters and a dedicated trusted SQLite connection. Tests exercise
synthetic real signatures and historical journal replay. No verdict grants
execution authority.
