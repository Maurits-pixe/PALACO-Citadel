'use strict';
// v7.108 — externally pinned independent custody receipt for an exact, review-only v7.107 quorum.
// No I/O, persistence, release authority, root activation or automatic publication.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint,rosterDigest}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyHistoryBoundQuorum}=require('./github-proof-v7107-history-bound-quorum.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-SIGNED-REVIEW-RECEIPT-V7108\0','utf8');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function receiptPayload({receipt_id,quorum,endorsements,witness_id}){
 assert.match(receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid independent receipt ID');
 assert.match(witness_id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid custodian identity');
 assert.ok(quorum&&quorum.quorum_verified_for_review_only===true,'Verified review-only quorum required');
 assert.equal(quorum.authorization,'DENY');
 assert.equal(quorum.release_approved,false);
 assert.equal(quorum.go13,'DRAFT / HOLD / DENY');
 assert.ok(Array.isArray(endorsements)&&endorsements.length===2,'Exact reviewer endorsements required');
 return {schema:'palaco.citadel.atelier.independent-signed-review-receipt/1',
  receipt_id,witness_id,quorum_sha256:sha(canonical(quorum)),
  reviewer_endorsements_sha256:sha(canonical(endorsements)),
  roster_head_sha256:quorum.head_sha256,history_sha256:quorum.history_sha256,
  roster_revision:quorum.current_revision,review_receipt_sha256:quorum.review_receipt_sha256,
  scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function verifySignedReviewReceipt({
 handoff,genesis,transitions,pins,endorsements,receipt,witness,
 trusted_witness_spki_sha256,trusted_receipt_sha256,spent_receipt_ids,
 conflicting_receipt_heads
}){
 const quorum=verifyHistoryBoundQuorum({handoff,genesis,transitions,pins,endorsements});
 assert.ok(receipt&&Object.getPrototypeOf(receipt)===Object.prototype,'Original signed receipt required');
 assert.deepEqual(Object.keys(receipt).sort(),['payload','signature'],'Unexpected receipt fields');
 assert.ok(witness&&Object.getPrototypeOf(witness)===Object.prototype,'Independent external witness required');
 assert.match(trusted_witness_spki_sha256||'',/^[a-f0-9]{64}$/,'Missing external witness key pin');
 assert.match(trusted_receipt_sha256||'',/^[a-f0-9]{64}$/,'Missing external receipt digest pin');
 assert.ok(Array.isArray(spent_receipt_ids)&&spent_receipt_ids.length<=100000,'External spent-ID snapshot required');
 assert.ok(Array.isArray(conflicting_receipt_heads)&&conflicting_receipt_heads.length<=100000,
  'External conflicting-head snapshot required');
 assert.ok(spent_receipt_ids.every(x=>typeof x==='string'),'Invalid spent-ID registry');
 assert.ok(conflicting_receipt_heads.every(isSha),'Invalid conflicting-head registry');
 const p=receipt.payload;
 assert.ok(p&&Object.getPrototypeOf(p)===Object.prototype,'Plain original receipt payload required');
 const expected=receiptPayload({receipt_id:p.receipt_id,witness_id:witness.id,quorum,endorsements});
 assert.deepEqual(p,expected,'Signed receipt does not bind exact latest reviewer quorum/history');
 assert.ok(!spent_receipt_ids.includes(p.receipt_id),'Previously spent receipt ID replay');
 assert.ok(!conflicting_receipt_heads.some(x=>x!==pins.head_sha256),'Conflicting externally observed reviewer head');
 assert.match(witness.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid independent custodian identity');
 assert.equal(typeof witness.public_key_pem,'string','Missing independent witness key');
 const key=crypto.createPublicKey(witness.public_key_pem);
 assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 witness keys allowed');
 const actualPin=fingerprint(key);
 assert.equal(actualPin,witness.spki_sha256,'Witness SPKI identity mismatch');
 assert.equal(actualPin,trusted_witness_spki_sha256,'Witness differs from independent external trust pin');
 // The custodian cannot be a reviewer in any of the historical rosters.
 const allReviewerPins=new Set([
  ...genesis.reviewers,...transitions.flatMap(t=>t.roster.reviewers)
 ].map(r=>r.spki_sha256));
 assert.ok(!allReviewerPins.has(actualPin),'Witness key reused by a historical reviewer');
 const receiptDigest=sha(canonical(receipt));
 assert.equal(receiptDigest,trusted_receipt_sha256,'Receipt differs from externally pinned original bytes');
 assert.match(receipt.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid receipt signature encoding');
 const signature=Buffer.from(receipt.signature,'base64url');
 assert.equal(signature.length,64,'Noncanonical receipt signature length');
 assert.equal(signature.toString('base64url'),receipt.signature,'Noncanonical receipt signature');
 assert.ok(crypto.verify(null,Buffer.concat([DOMAIN,Buffer.from(canonical(p))]),key,signature),
  'Invalid independent receipt signature');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-independent-review-receipt/1',
  receipt_id:p.receipt_id,receipt_sha256:receiptDigest,witness_spki_sha256:actualPin,
  reviewer_head_sha256:quorum.head_sha256,history_sha256:quorum.history_sha256,
  quorum_sha256:p.quorum_sha256,roster_revision:quorum.current_revision,
  review_only_verified:true,authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,receiptPayload,verifySignedReviewReceipt};
