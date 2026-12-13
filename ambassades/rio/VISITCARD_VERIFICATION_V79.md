# PALACO RIO VisitCard v7.9 — Independent Historical State Roots & Fork Accountability

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, production rollout,
key activation, issuance, external authority, or public-site modification.

## Verification chain

1. Revalidate the v7.3–v7.8 trust chain before assessing v7.9 evidence.
2. Require two independently pinned Ed25519 observer identities/keys, disjoint
   from the historical governors, auditors, TSA, revocation authority,
   freshness witnesses and custodians.
3. For each epoch, cryptographically commit to **both** signed v7.8 custodian
   checkpoints in fixed signer order; bind their complete checkpoint digests,
   event count, event-prefix hash, epoch and prior historical root.
4. Require both independent observers to sign exactly that root subject
   for every historical epoch. Verify the complete ordered root chain and
   the independently pinned latest root plus full evidence digest.
5. Reject missing/duplicated observers, mismatching historical states,
   stale final attestations, wrong predecessor, reused keys or rollback.
6. Accept a *fork exhibit* as cryptographically authenticated only if
   an alternate valid custodian signature exists for the exact same epoch
   and predecessor with a **different signed payload**. An authenticated
   conflict produces CRYPTOGRAPHIC_EQUIVOCATION_PROVEN_HOLD.
7. Invalid accusations are not accepted as authenticated fork evidence.
   Every result remains informational; execution_permitted is always false.

## Security/assurance boundaries

This verifier detects supplied, signed equivocation exhibits but cannot
search the Internet for undisclosed conflicting publications. Absence of
submitted fork evidence is not proof of absence of forks. Independence of
human custodians, an externally maintained high-water pin, reliable time
sources, and historical completeness of registered key revocations are
external operational obligations.

Root attestation is an internal, domain-separated Ed25519 proof protocol;
it is not a certified transparency-log or RFC 9162 audit/consistency proof.
No real external audit roots or production revocation directory are enrolled.
Do not interpret a synthetic regression as production authorization.
The seven pre-existing external GO-13 blockers remain enforced.
