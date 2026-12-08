'use strict';
// v7.109 — read-only append-only continuity verification of signed review receipts.
// No mutable store or crash durability is established by this pure verifier.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifySignedReviewReceipt}=require('./github-proof-v7108-signed-review-receipt.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-REVIEW-RECEIPT-LEDGER-V7109\0';
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=hash(DOMAIN+'GENESIS');
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Plain ledger entry required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['evidence','previous_sha256','sequence'].sort(),'Unexpected ledger entry fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,'Invalid ledger sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid ledger predecessor hash');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,'Plain ledger evidence required');
 return hash(DOMAIN+canonical(entry));
}
function verifyLedger({entries,anchors,trusted_witness_spki_sha256,external_receipt_pins}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=128,
  'Bounded nonempty receipt ledger required');
 assert.ok(anchors&&Object.getPrototypeOf(anchors)===Object.prototype,'Independent ledger anchors required');
 assert.equal(anchors.genesis_sha256,GENESIS_SHA256,'Incorrect independently pinned ledger genesis');
 assert.ok(isSha(anchors.head_sha256),'Independent latest ledger head required');
 assert.ok(Number.isSafeInteger(anchors.floor_sequence)&&anchors.floor_sequence>=1,
  'Independent anti-rollback floor sequence required');
 assert.ok(isSha(anchors.floor_sha256),'Independent anti-rollback floor hash required');
 assert.ok(Array.isArray(trusted_witness_spki_sha256)&&trusted_witness_spki_sha256.length>=1&&trusted_witness_spki_sha256.length<=64,
  'External witness trust roster required');
 assert.ok(trusted_witness_spki_sha256.every(isSha),'Invalid external witness SPKI pin');
 assert.equal(new Set(trusted_witness_spki_sha256).size,trusted_witness_spki_sha256.length,'Duplicate independent witness key pins');
 assert.ok(external_receipt_pins&&Object.getPrototypeOf(external_receipt_pins)===Object.prototype,
  'External original receipt pin registry required');
 let previous=GENESIS_SHA256,floorMatched=false;
 const spent=new Set(),receiptDigests=new Set();
 const accepted=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.equal(entry.sequence,i+1,'Ledger gap, duplicate or reordered sequence');
  assert.equal(entry.previous_sha256,previous,'Ledger predecessor mismatch');
  const ev=entry.evidence;
  assert.deepEqual(Object.keys(ev).sort(),
   ['handoff','genesis','transitions','pins','endorsements','receipt','witness'].sort(),
   'Unexpected entry evidence fields');
  const id=ev.receipt?.payload?.receipt_id;
  assert.ok(typeof id==='string','Missing historical receipt ID');
  assert.ok(!spent.has(id),'Receipt ID replay in historical ledger');
  assert.ok(Object.hasOwn(external_receipt_pins,id),'Missing independent original receipt pin');
  const pin=external_receipt_pins[id];
  assert.ok(isSha(pin),'Invalid externally pinned original receipt');
  assert.ok(trusted_witness_spki_sha256.includes(ev.witness?.spki_sha256),
   'Historical witness not in independently trusted roster');
  // Re-run the entire v7.108 -> v7.107 -> v7.106 -> v7.105 proof chain.
  const verified=verifySignedReviewReceipt({...ev,
   trusted_witness_spki_sha256:ev.witness.spki_sha256,
   trusted_receipt_sha256:pin,
   spent_receipt_ids:[...spent],
   conflicting_receipt_heads:[]});
  assert.ok(!receiptDigests.has(verified.receipt_sha256),'Original signed receipt replay');
  spent.add(id);receiptDigests.add(verified.receipt_sha256);
  const digest=entryDigest(entry);
  if(entry.sequence===anchors.floor_sequence){
   assert.equal(digest,anchors.floor_sha256,'Independent rollback floor does not match historical entry');
   floorMatched=true;
  }
  accepted.push({sequence:entry.sequence,receipt_id:id,entry_sha256:digest,
   receipt_sha256:verified.receipt_sha256,roster_head_sha256:verified.reviewer_head_sha256});
  previous=digest;
 }
 assert.equal(previous,anchors.head_sha256,'Historical head differs from independent latest pin');
 assert.ok(floorMatched,'Ledger falls below independently pinned rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-review-receipt-ledger/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:anchors.floor_sequence,floor_sha256:anchors.floor_sha256,
  receipt_count:accepted.length,last_sequence:entries.length,
  receipts:Object.freeze(accepted.map(x=>Object.freeze(x))),
  verified_review_only:true,authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyLedger};
