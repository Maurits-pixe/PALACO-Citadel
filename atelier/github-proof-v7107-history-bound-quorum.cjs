'use strict';
// v7.107 — chain-verified head roster is the sole authority for review-only quorum.
const assert=require('node:assert/strict');
const {rosterDigest,verifyQuorum}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyHistory}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
function verifyHistoryBoundQuorum({handoff,genesis,transitions,pins,endorsements}) {
 const history=verifyHistory({genesis,transitions,pins});
 assert.equal(history.authorization,'DENY');
 assert.equal(history.release_approved,false);
 assert.equal(history.go13,'DRAFT / HOLD / DENY');
 assert.equal(rosterDigest(history.roster),pins.head_sha256,'Verified reviewer roster head mismatch');
 assert.equal(history.current_revision,history.roster.revision,'Verified roster revision mismatch');
 // Do not accept caller-supplied roster or quorum anchor: both derive from
 // the cryptographically verified, externally pinned latest historical state.
 const quorum=verifyQuorum({handoff,roster:history.roster,endorsements,
  trusted_roster_sha256:pins.head_sha256});
 assert.equal(quorum.roster_revision,history.current_revision);
 assert.equal(quorum.authorization,'DENY');
 assert.equal(quorum.release_approved,false);
 return Object.freeze({schema:'palaco.citadel.atelier.history-bound-review-quorum/1',
  genesis_sha256:history.genesis_sha256,head_sha256:history.head_sha256,
  floor_revision:history.floor_revision,floor_sha256:history.floor_sha256,
  history_sha256:history.history_sha256,current_revision:history.current_revision,
  verified_transitions:history.verified_transitions,
  reviewers:Object.freeze([...quorum.reviewers]),review_receipt_sha256:quorum.review_receipt_sha256,
  signed_payload_sha256:quorum.signed_payload_sha256,
  quorum_verified_for_review_only:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={verifyHistoryBoundQuorum};
