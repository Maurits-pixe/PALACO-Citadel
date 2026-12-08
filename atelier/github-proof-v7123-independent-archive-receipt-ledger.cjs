'use strict';
// v7.123 — bounded historical independent archive receipt chain, read-only.
// Full original Ed25519 signatures and portable proof checked for every entry.
// Independent head/floor, original receipt hashes, witness rosters required.
// No delivery, local persistence, real root issuance or release authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_RECEIPT_SHA256,verifyArchiveReceipt}=
 require('./github-proof-v7122-independent-archive-receipts.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-HISTORICAL-ARCHIVE-RECEIPT-LEDGER-V7123\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const EVIDENCE_FIELDS=[
 'archive','trust','payload','attestations','archival_witnesses',
 'external_witness_spki_sha256','external_receipt_sha256'
].sort();
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
  'Plain historical receipt entry required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['evidence','previous_sha256','sequence'].sort(),'Unexpected archive receipt ledger fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,
  'Invalid historical archive receipt sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid archive receipt entry predecessor SHA');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,
  'Missing original signed archive receipt evidence');
 return sha(DOMAIN+canonical(entry));
}
function verifyArchiveReceiptHistory({entries,pins,external_original_receipt_pins,
 independent_archival_witness_rosters,external_receipt_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty historical archive receipt chain required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independently pinned archive receipt ledger anchors required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent archive receipt genesis mismatch');
 assert.ok(isSha(pins.head_sha256),'Missing independent latest archive receipt head');
 assert.ok(Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Invalid independent archive receipt floor sequence');
 assert.ok(isSha(pins.floor_sha256),'Missing independent archive receipt floor digest');
 assert.ok(external_original_receipt_pins&&
  Object.getPrototypeOf(external_original_receipt_pins)===Object.prototype,
  'Independently pinned original archive receipts required');
 assert.ok(independent_archival_witness_rosters&&
  Object.getPrototypeOf(independent_archival_witness_rosters)===Object.prototype,
  'Independent archival witness identity history required');
 assert.ok(Array.isArray(external_receipt_observations)&&
  external_receipt_observations.length<=128,
  'Independent published receipt observations required');
 const observations=new Map();
 for(const o of external_receipt_observations){
  assert.match(o?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,
   'Invalid historical externally observed receipt ID');
  assert.ok(isSha(o.receipt_sha256),'Invalid historical external receipt observation hash');
  const previous=observations.get(o.receipt_id);
  assert.ok(!previous||previous===o.receipt_sha256,
   'Independent sources report conflicting original archive receipts');
  observations.set(o.receipt_id,o.receipt_sha256);
 }
 let prior=GENESIS_SHA256,priorReceipt=GENESIS_RECEIPT_SHA256;
 let floorSeen=false;
 const spent=new Set(),reports=[],publishedHeads=new Map();
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
   'Missing original archive receipt entry');
  assert.equal(entry.sequence,i+1,'Historical archive receipt ledger gap/reordering');
  assert.equal(entry.previous_sha256,prior,'Historical archive receipt predecessor mismatch');
  const evidence=entry.evidence;
  assert.ok(evidence&&Object.getPrototypeOf(evidence)===Object.prototype,
   'Original archive receipt proof missing');
  assert.deepEqual(Object.keys(evidence).sort(),EVIDENCE_FIELDS,
   'Unexpected original archive receipt evidence fields');
  const payload=evidence.payload,id=payload?.receipt_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid original archive receipt ID');
  assert.equal(payload.receipt_sequence,entry.sequence,'Historical receipt sequence mismatch');
  assert.ok(!spent.has(id),'Historical receipt ID replay');
  assert.ok(Object.hasOwn(external_original_receipt_pins,id),
   'Missing independently pinned original signed archive receipt');
  assert.ok(Object.hasOwn(independent_archival_witness_rosters,id),
   'Missing independently pinned original archival witness roster');
  assert.equal(evidence.external_receipt_sha256,external_original_receipt_pins[id],
   'Historical original receipt differs from independent pin');
  assert.deepEqual(evidence.external_witness_spki_sha256,independent_archival_witness_rosters[id],
   'Historical witness roster differs from independent pin');
  // The predecessor must be the actual verified original receipt hash,
  // not merely a signature claim or a self-reported reference.
  assert.equal(payload.previous_receipt_sha256,priorReceipt,
   'Historical archive receipt predecessor continuity mismatch');
  const result=verifyArchiveReceipt({...evidence,
   spent_receipt_ids:[...spent],external_previous_receipt_sha256:priorReceipt,
   external_receipt_observations:external_receipt_observations.filter(o=>o.receipt_id===id)});
  assert.equal(result.authorization,'DENY');
  assert.equal(result.release_approved,false);
  assert.equal(result.receipt_sha256,external_original_receipt_pins[id],
   'Original verified archival receipt SHA differs from independent trust');
  const observed=observations.get(id);
  assert.ok(!observed||observed===result.receipt_sha256,
   'Conflicting independently published historical archive receipt');
  const previousArchive=publishedHeads.get(result.archive_sha256);
  if(previousArchive)assert.equal(previousArchive,result.checkpoint_head_sha256,
   'Same original archive has conflicting checkpoint head publications');
  publishedHeads.set(result.archive_sha256,result.checkpoint_head_sha256);
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent historical receipt rollback floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,receipt_id:id,
   receipt_sha256:result.receipt_sha256,archive_sha256:result.archive_sha256,
   checkpoint_head_sha256:result.checkpoint_head_sha256,
   entry_sha256:digest,independent_witnesses_verified:result.independent_witnesses_verified}));
  priorReceipt=result.receipt_sha256;prior=digest;spent.add(id);
 }
 assert.equal(prior,pins.head_sha256,'Independent latest archive receipt ledger head mismatch');
 assert.ok(floorSeen,'Historical receipts below independently pinned rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-independent-archive-receipt-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:prior,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  receipt_count:reports.length,receipts:Object.freeze(reports),
  review_only_verified:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyArchiveReceiptHistory};
