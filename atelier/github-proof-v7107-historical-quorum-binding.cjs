'use strict';
// v7.107 — Bind reviewer endorsements to the latest *historically verified* trust roster.
// All anchors are caller-supplied out-of-band evidence, not automatically trusted here.
const assert=require('node:assert/strict');
const {verifyHistory}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
const {verifyQuorum,rosterDigest}=require('./github-proof-v7105-independent-review-quorum.cjs');

function verifyHistoricalQuorum({handoff,genesis,transitions,pins,endorsements,
  expected_latest_revision,expected_latest_sha256}){
 assert.ok(Number.isSafeInteger(expected_latest_revision)&&expected_latest_revision>=1,
  'Missing independent latest roster revision commitment');
 assert.match(expected_latest_sha256||'',/^[a-f0-9]{64}$/,
  'Missing independent latest roster hash commitment');
 assert.ok(pins&&typeof pins==='object','Missing independent history pins');
 assert.equal(pins.head_sha256,expected_latest_sha256,
  'Historical head conflicts with independently committed latest roster hash');
 const history=verifyHistory({genesis,transitions,pins});
 assert.equal(history.current_revision,expected_latest_revision,
  'Historically verified roster revision is not the committed latest revision');
 assert.equal(history.head_sha256,expected_latest_sha256,
  'Historically verified roster digest is not the committed latest digest');
 assert.equal(rosterDigest(history.roster),history.head_sha256,
  'Historically verified final reviewer roster mutated');
 assert.equal(history.release_approved,false,'Historical verification cannot authorize release');
 assert.equal(history.authorization,'DENY','Historical verification authority mismatch');
 // Deliberately pass ONLY the final verified snapshot, never a caller-selected roster.
 const quorum=verifyQuorum({
  handoff,roster:history.roster,endorsements,
  trusted_roster_sha256:history.head_sha256
 });
 assert.equal(quorum.roster_revision,expected_latest_revision,
  'Review proof roster revision does not match latest historical roster');
 assert.equal(quorum.release_approved,false,'Reviewer quorum cannot authorize release');
 assert.equal(quorum.authorization,'DENY','Reviewer proof authority mismatch');
 return Object.freeze({
  schema:'palaco.citadel.atelier.historical-review-quorum-binding/1',
  verified_historical_transition_count:history.verified_transitions,
  trusted_genesis_sha256:history.genesis_sha256,
  trusted_latest_roster_sha256:history.head_sha256,
  trusted_latest_roster_revision:history.current_revision,
  externally_pinned_floor_sha256:history.floor_sha256,
  externally_pinned_floor_revision:history.floor_revision,
  review_receipt_sha256:quorum.review_receipt_sha256,
  verified_independent_reviewers:quorum.reviewers,
  signed_review_payload_sha256:quorum.signed_payload_sha256,
  purpose:'REVIEW_ONLY',
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'
 });
}
module.exports={verifyHistoricalQuorum};
