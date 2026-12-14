# RIO VisitCard v31.3 — Independent External Evidence & Constitutional Blocker Attestation

GO-13: DRAFT / HOLD / DENY. Stacked verification-only candidate.

Verify the full v31.1 current evidence and v31.2 signed audit ledger
checkpoint and history inside one caller-owned read transaction. A
separate fixed Ed25519 attestor pair signs each candidate's exact
blocker ID, federation, current audit digest, ledger head/checkpoint,
evidence bytes digest and size. Seven known conditions; zero to seven
candidates, one per blocker, unique evidence and attestation digests.
Each opaque evidence input is bounded to 32 KiB. A separate checkpoint
pair signs the complete sorted evidence set and the derived status of
each condition. Both pairs must be disjoint from one another, all
current/historical top-level roles and captured historical tenant roles.

The caller supplies independently authenticated roster, source and
evidence checkpoint pins and stable inputs. The result verifies
cryptographic bindings, not actual compliance or truth of external
claims. ATTESTED_CANDIDATE is not CLOSED. All seven original blockers
remain in the signed checkpoint, production_ready is always false and
authorization DENY. Empty candidate sets are accepted only as explicit
missing evidence reports. No evidence discovery, network retrieval,
external publication, trusted time, persistence, real-world independence
or operational authorization. Test artifacts and keys are synthetic.
No merge/deployment. A future durable evidence ledger must bind prior
candidate sets and independently authenticated publication receipts.
