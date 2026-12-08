'use strict';
// v7.134 — read-only historical portable custody archive receipt ledger.
// Independently pinned original receipt, witness roster, genesis/head/floor
// and external observations are mandatory. Never authorizes production.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_RECEIPT_SHA256,verifyPortableCustodyArchiveReceipt}=
 require('./github-proof-v7133-independent-portable-custody-archive-receipts.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-PORTABLE-CUSTODY-ARCHIVE-RECEIPT-LEDGER-V7134\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const EVIDENCE_FIELDS=[
 'archive','trust','payload','attestations','independent_archive_witnesses',
 'external_archive_witness_spki_sha256','external_receipt_sha256'
].sort();
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
  'Plain original custody archive receipt history entry required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['sequence','previous_sha256','evidence'].sort(),
  'Unexpected custody archive receipt history fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,
  'Invalid custody archive receipt history sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid custody archive predecessor entry hash');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,
  'Missing original signed custody archive receipt evidence');
 return sha(DOMAIN+canonical(entry));
}
function verifyCustodyArchiveReceiptHistory({entries,pins,
 external_original_receipt_pins,independent_historical_archive_witness_rosters,
 external_receipt_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty historical custody archive receipt chain required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independent custody archive genesis/head/floor required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,
  'Independent custody archive genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&
  Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Invalid independent custody archive head/floor pins');
 assert.ok(external_original_receipt_pins&&
  Object.getPrototypeOf(external_original_receipt_pins)===Object.prototype,
  'Independent original custody archive receipt SHA register required');
 assert.ok(independent_historical_archive_witness_rosters&&
  Object.getPrototypeOf(independent_historical_archive_witness_rosters)===Object.prototype,
  'Independent historical archive witness key registers required');
 assert.ok(Array.isArray(external_receipt_observations)&&
  external_receipt_observations.length<=128,
  'Bounded independent archive receipt observations required');
 const observations=new Map();
 for(const o of external_receipt_observations){
  assert.match(o?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,
   'Invalid externally witnessed custody archive receipt ID');
  assert.ok(isSha(o.receipt_sha256),'Invalid independently observed archive receipt SHA');
  const existing=observations.get(o.receipt_id);
  assert.ok(!existing||existing===o.receipt_sha256,
   'Independent historical custody archive observers report split view');
  observations.set(o.receipt_id,o.receipt_sha256);
 }
 let previous=GENESIS_SHA256,previousReceipt=GENESIS_RECEIPT_SHA256,floorSeen=false;
 const spent=new Set(),reports=[],heads=new Map();
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
   'Original custody archive receipt history entry required');
  assert.equal(entry.sequence,i+1,'Custody archive receipt history gap or reordering');
  assert.equal(entry.previous_sha256,previous,
   'Custody archive receipt ledger predecessor mismatch');
  const ev=entry.evidence;
  assert.ok(ev&&Object.getPrototypeOf(ev)===Object.prototype,
   'Missing original custody archive receipt attestation');
  assert.deepEqual(Object.keys(ev).sort(),EVIDENCE_FIELDS,
   'Unexpected original custody archive receipt evidence fields');
  const payload=ev.payload,id=payload?.receipt_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid original archive receipt ID');
  assert.equal(payload.receipt_sequence,entry.sequence,
   'Original custody archive receipt sequence differs from ledger');
  assert.ok(!spent.has(id),'Historical custody archive receipt ID replay');
  assert.ok(Object.hasOwn(external_original_receipt_pins,id),
   'Missing independent original signed custody archive receipt SHA');
  assert.ok(Object.hasOwn(independent_historical_archive_witness_rosters,id),
   'Missing historical independent custody archive witness roster');
  assert.equal(ev.external_receipt_sha256,external_original_receipt_pins[id],
   'Historical original custody archive receipt SHA differs from independent pin');
  assert.deepEqual(ev.external_archive_witness_spki_sha256,
   independent_historical_archive_witness_rosters[id],
   'Historical custody archive witness roster differs from external pin');
  assert.equal(payload.previous_receipt_sha256,previousReceipt,
   'Original custody archive receipt predecessor not independently verified');
  const result=verifyPortableCustodyArchiveReceipt({...ev,
   external_previous_receipt_sha256:previousReceipt,
   independent_spent_receipt_ids:[...spent],
   external_receipt_observations:external_receipt_observations.filter(o=>o.receipt_id===id)});
  assert.equal(result.authorization,'DENY');assert.equal(result.release_approved,false);
  assert.equal(result.receipt_sha256,external_original_receipt_pins[id],
   'Original signed custody archive receipt differs from independent receipt anchor');
  const observed=observations.get(id);
  assert.ok(!observed||observed===result.receipt_sha256,
   'Conflicting independent historical custody archive receipt publication');
  const earlierHead=heads.get(result.archive_sha256);
  if(earlierHead)assert.equal(earlierHead,result.custody_head_sha256,
   'Same original custody archive published with conflicting historical heads');
  heads.set(result.archive_sha256,result.custody_head_sha256);
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,
    'Independent historical custody archive rollback floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,receipt_id:id,
   receipt_sha256:result.receipt_sha256,archive_sha256:result.archive_sha256,
   snapshot_sha256:result.snapshot_sha256,custody_head_sha256:result.custody_head_sha256,
   entry_sha256:digest,independent_witnesses_verified:result.independent_witnesses_verified}));
  previous=digest;previousReceipt=result.receipt_sha256;spent.add(id);
 }
 assert.equal(previous,pins.head_sha256,
  'Independent latest custody archive receipt ledger head mismatch');
 assert.ok(floorSeen,'Historical custody archive receipts below independent rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-custody-archive-receipt-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  receipt_count:reports.length,receipts:Object.freeze(reports),review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyCustodyArchiveReceiptHistory};
