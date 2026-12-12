# PALACO RIO VisitCard v8.8 — External Transport Checkpoints & Historical Revocation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout,
key activation, website publication, issuance or authority escalation.

## Verifier contracts

1. Revalidate the complete v7.3–v8.7 trust chain and its independently
   pinned transport-witness succession history before checkpoint review.
2. Supply historical witness revocations as a bounded canonical list.
   Each entry names one exact registered witness identity/public key,
   an effective timestamp, and a reason. Require an independently
   pinned SHA-256 digest of the *entire* revocation history.
3. Reject unknown, duplicated, malformed and future-dated revocations.
   Check the active witness's historical revocation effective time
   against the v8.6 independently signed dispatch timestamp; refuse any
   transport attestation that claims dispatch after revocation.
4. Bind the full succession sequence, pinned chain head and history
   digest, transport-evidence digest and revocation-list digest into
   a single historical checkpoint subject.
5. Require two different externally pinned Ed25519 observer identities
   and keys, disjoint from the initial/latest transport witness, sender,
   challenge issuer and recipients. Verify separately domain-separated
   signatures over the same state and GO-13 HOLD.
6. Require recent checkpoint observations within the externally supplied
   trusted-clock interval (maximum 300 seconds old and 30 seconds ahead)
   and not earlier than the declared transport dispatch timestamp.
7. Compare the canonical full checkpoint-evidence bundle digest to a
   separately retained SHA-256 checkpoint pin. Never grant execution.

## Limits of assurance

This version **does not cryptographically authenticate the source or
chronological publication of the revocation records**. The separately
retained SHA-256 pin ensures agreement with a chosen snapshot but is
not itself a signed revocation authority or an externally published
transparency-log checkpoint. A maliciously incomplete externally
supplied list can falsely omit known historical revocations.

An old successor transition is verified cryptographically, but because
the v8.7 bilateral transition payload has no independently certified
timestamp, this module cannot establish whether a historical transition
was signed before or after a preceding key was revoked. It must not be
presented as exhaustive historical revocation enforcement. The proposed
next construction should add independently signed effective-time
intervals and authenticated revocation-root lineage.

Similarly, two test Ed25519 keys do not establish physical independence
of custodians. This is informational verification of supplied evidence,
not a real external witness service. A transport observation remains a
signed timestamp claim rather than guaranteed network telemetry.

GO-13 HOLD/DENY and the original fork quarantine remain in force.
