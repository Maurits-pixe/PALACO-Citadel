'use strict';
// v7.126 — bounded, read-only historical recovery witness ledger.
// Independently pinned receipt hashes, historical witness rosters, head/floor
// and observations are mandatory. Never clear a crash lock or authorize GO.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyRecoveryWitnesses}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-RECOVERY-WITNESS-HISTORY-V7126\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const EVIDENCE_FIELDS=[
 'directory','pins','external_original_receipt_pins',
 'independent_archival_witness_rosters','external_receipt_observations',
 'expected_snapshot_sha256','recovery_id','decision','attestations',
 'independent_recovery_witnesses','trusted_recovery_witness_spki_sha256',
 'external_decision_sha256'
].sort();
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
  'Plain historical recovery witness record required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['sequence','previous_sha256','previous_decision_sha256','evidence'].sort(),
  'Unexpected historical recovery record fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,
  'Invalid historical recovery sequence');
 assert.ok(isSha(entry.previous_sha256)&&isSha(entry.previous_decision_sha256),
  'Invalid historical recovery predecessor digests');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,
  'Missing historical original recovery witness proof');
 return sha(DOMAIN+canonical(entry));
}
function verifyRecoveryWitnessHistory({entries,pins,external_original_decision_pins,
 independent_historical_recovery_witness_rosters,external_recovery_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty recovery witness ledger required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independent recovery history ledger trust pins required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,
  'Independent historical recovery genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&
  Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Independent historical recovery head/floor pins required');
 assert.ok(external_original_decision_pins&&
  Object.getPrototypeOf(external_original_decision_pins)===Object.prototype,
  'Independently pinned signed original recovery decision hashes required');
 assert.ok(independent_historical_recovery_witness_rosters&&
  Object.getPrototypeOf(independent_historical_recovery_witness_rosters)===Object.prototype,
  'Independently pinned historical recovery witness rosters required');
 assert.ok(Array.isArray(external_recovery_observations)&&
  external_recovery_observations.length<=128,
  'Bounded independent recovery conflict observations required');
 const observations=new Map();
 for(const o of external_recovery_observations){
  assert.match(o?.recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,
   'Invalid externally witnessed recovery ID');
  assert.ok(isSha(o.decision_sha256),'Invalid externally observed recovery SHA');
  const prior=observations.get(o.recovery_id);
  assert.ok(!prior||prior===o.decision_sha256,
   'Independent sources report conflicting historical recovery decisions');
  observations.set(o.recovery_id,o.decision_sha256);
 }
 let previous=GENESIS_SHA256,priorDecision=GENESIS_SHA256,floorSeen=false;
 const spent=new Set(),reports=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
   'Missing historical recovery ledger entry');
  assert.equal(entry.sequence,i+1,'Historical recovery ledger gap, duplicate or reordering');
  assert.equal(entry.previous_sha256,previous,
   'Historical recovery entry predecessor digest mismatch');
  assert.equal(entry.previous_decision_sha256,priorDecision,
   'Historical recovery decision predecessor digest mismatch');
  const ev=entry.evidence;
  assert.ok(ev&&Object.getPrototypeOf(ev)===Object.prototype,
   'Missing original historical recovery witness evidence');
  assert.deepEqual(Object.keys(ev).sort(),EVIDENCE_FIELDS,
   'Unexpected original historical recovery evidence fields');
  const id=ev.recovery_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid original recovery ID');
  assert.ok(!spent.has(id),'Historical recovery ID replay');
  assert.ok(Object.hasOwn(external_original_decision_pins,id),
   'Missing independently pinned original recovery decision digest');
  assert.equal(ev.external_decision_sha256,external_original_decision_pins[id],
   'Historical original recovery digest differs from independent trust');
  assert.ok(Object.hasOwn(independent_historical_recovery_witness_rosters,id),
   'Missing independently pinned historical recovery witness roster');
  assert.deepEqual(ev.trusted_recovery_witness_spki_sha256,
   independent_historical_recovery_witness_rosters[id],
   'Historical recovery witness roster differs from external pin');
  const result=verifyRecoveryWitnesses({...ev,spent_recovery_ids:[...spent],
   external_recovery_observations:external_recovery_observations.filter(o=>o.recovery_id===id)});
  assert.equal(result.authorization,'DENY');
  assert.equal(result.release_approved,false);
  assert.equal(result.decision_sha256,external_original_decision_pins[id],
   'Historical signed recovery decision not independently anchored');
  const observed=observations.get(id);
  assert.ok(!observed||observed===result.decision_sha256,
   'Independent historical recovery split view');
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent historical recovery rollback floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,recovery_id:id,
   decision_sha256:result.decision_sha256,
   receipt_head_sha256:result.receipt_head_sha256,
   snapshot_sha256:result.snapshot_sha256,
   lock_present:result.lock_present,entry_sha256:digest,
   independent_signatures_verified:result.independent_witnesses_verified}));
  previous=digest;priorDecision=result.decision_sha256;spent.add(id);
 }
 assert.equal(previous,pins.head_sha256,'Independent latest recovery witness ledger head mismatch');
 assert.ok(floorSeen,'Historical recovery records below independently pinned rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-recovery-witness-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  recovery_count:reports.length,recoveries:Object.freeze(reports),
  review_only_verified:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyRecoveryWitnessHistory};
