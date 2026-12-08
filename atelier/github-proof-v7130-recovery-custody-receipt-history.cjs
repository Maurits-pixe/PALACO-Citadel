'use strict';
// v7.130 — bounded read-only historical portable recovery custody receipts.
// Out-of-band original receipt SHA, archival witness rosters, history head/floor
// and split-view observations must be independently authenticated.
// No publication, network operation, root activation or merge authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_RECEIPT_SHA256,verifyRecoveryCustodyReceipt}=
 require('./github-proof-v7129-independent-portable-recovery-receipts.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-RECOVERY-CUSTODY-RECEIPT-LEDGER-V7130\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const EVIDENCE_FIELDS=[
 'archive','trust','payload','attestations','independent_custody_witnesses',
 'external_custody_witness_spki_sha256','external_receipt_sha256'
].sort();
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
  'Plain original recovery custody history record required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['sequence','previous_sha256','evidence'].sort(),
  'Unexpected recovery custody receipt history fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,
  'Invalid historical recovery custody sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid recovery custody entry predecessor SHA');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,
  'Original recovery custody receipt evidence required');
 return sha(DOMAIN+canonical(entry));
}
function verifyRecoveryCustodyReceiptHistory({entries,pins,
 external_original_receipt_pins,independent_historical_custody_witness_rosters,
 external_receipt_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty recovery custody receipt history required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independent recovery custody history pins required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,
  'Independent recovery custody genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&
  Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Independent recovery custody head/floor required');
 assert.ok(external_original_receipt_pins&&
  Object.getPrototypeOf(external_original_receipt_pins)===Object.prototype,
  'Independent original recovery custody receipt registry required');
 assert.ok(independent_historical_custody_witness_rosters&&
  Object.getPrototypeOf(independent_historical_custody_witness_rosters)===Object.prototype,
  'Independent historical recovery custody witness registry required');
 assert.ok(Array.isArray(external_receipt_observations)&&
  external_receipt_observations.length<=128,
  'Bounded independent recovery custody conflict observations required');
 const observations=new Map();
 for(const obs of external_receipt_observations){
  assert.match(obs?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,
   'Invalid witnessed historical recovery custody receipt ID');
  assert.ok(isSha(obs.receipt_sha256),'Invalid observed historical custody receipt SHA');
  const prior=observations.get(obs.receipt_id);
  assert.ok(!prior||prior===obs.receipt_sha256,
   'Independent historical recovery custody observers disagree');
  observations.set(obs.receipt_id,obs.receipt_sha256);
 }
 let previous=GENESIS_SHA256,priorReceipt=GENESIS_RECEIPT_SHA256,floorSeen=false;
 const spent=new Set(),reports=[],publishedArchiveHeads=new Map();
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
   'Missing original recovery custody receipt entry');
  assert.equal(entry.sequence,i+1,'Historical recovery custody ledger gap or reordering');
  assert.equal(entry.previous_sha256,previous,
   'Historical recovery custody entry predecessor mismatch');
  const ev=entry.evidence;
  assert.ok(ev&&Object.getPrototypeOf(ev)===Object.prototype,
   'Missing original recovery custody evidence');
  assert.deepEqual(Object.keys(ev).sort(),EVIDENCE_FIELDS,
   'Unexpected original recovery custody evidence fields');
  const payload=ev.payload,id=payload?.receipt_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid original recovery custody receipt ID');
  assert.equal(payload.receipt_sequence,entry.sequence,
   'Original recovery custody receipt sequence differs from ledger');
  assert.ok(!spent.has(id),'Historical recovery custody receipt ID replay');
  assert.ok(Object.hasOwn(external_original_receipt_pins,id),
   'Missing independently pinned original recovery custody receipt');
  assert.ok(Object.hasOwn(independent_historical_custody_witness_rosters,id),
   'Missing independent historical recovery custody witness generation');
  assert.equal(ev.external_receipt_sha256,external_original_receipt_pins[id],
   'Historical recovery custody receipt differs from independent original SHA');
  assert.deepEqual(ev.external_custody_witness_spki_sha256,
   independent_historical_custody_witness_rosters[id],
   'Historical recovery custody witness generation differs from independent pin');
  assert.equal(payload.previous_receipt_sha256,priorReceipt,
   'Recovery custody predecessor must match previously verified original receipt');
  const verified=verifyRecoveryCustodyReceipt({...ev,
   external_previous_receipt_sha256:priorReceipt,
   independent_spent_receipt_ids:[...spent],
   external_receipt_observations:external_receipt_observations.filter(o=>o.receipt_id===id)});
  assert.equal(verified.authorization,'DENY');
  assert.equal(verified.release_approved,false);
  assert.equal(verified.receipt_sha256,external_original_receipt_pins[id],
   'Original recovery custody receipt hash not independently anchored');
  const observed=observations.get(id);
  assert.ok(!observed||observed===verified.receipt_sha256,
   'Conflicting independently witnessed recovery custody receipt');
  const priorHead=publishedArchiveHeads.get(verified.archive_sha256);
  if(priorHead)assert.equal(priorHead,verified.recovery_head_sha256,
   'One original recovery archive has conflicting historical recovery heads');
  publishedArchiveHeads.set(verified.archive_sha256,verified.recovery_head_sha256);
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,
    'Independent historical recovery custody rollback floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,receipt_id:id,
   receipt_sha256:verified.receipt_sha256,
   recovery_head_sha256:verified.recovery_head_sha256,
   archive_sha256:verified.archive_sha256,entry_sha256:digest,
   independent_witnesses_verified:verified.independent_witnesses_verified}));
  previous=digest;priorReceipt=verified.receipt_sha256;spent.add(id);
 }
 assert.equal(previous,pins.head_sha256,
  'Independent latest recovery custody receipt history head mismatch');
 assert.ok(floorSeen,'Historical recovery custody receipts below independent rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-recovery-custody-receipt-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  receipt_count:reports.length,receipts:Object.freeze(reports),
  review_only_verified:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyRecoveryCustodyReceiptHistory};
