'use strict';
// v7.112 — verification-only independent recovery decision continuity.
// Each recorded decision is reverified against an independently supplied local
// snapshot and original Ed25519 witnesses. This module never publishes or
// durably writes the ledger/anchors; externally authenticated pins are required.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyRecovery}=require('./github-proof-v7111-independent-recovery.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-RECOVERY-DECISION-LEDGER-V7112\0';
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=hash(DOMAIN+'GENESIS');
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Plain recovery record required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['decision','previous_sha256','sequence'].sort(),'Unexpected recovery record fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,'Invalid recovery record sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid predecessor recovery hash');
 assert.ok(entry.decision&&Object.getPrototypeOf(entry.decision)===Object.prototype,
  'Plain original recovery evidence required');
 return hash(DOMAIN+canonical(entry));
}
function verifyRecoveryHistory({entries,pins,external_decision_pins,external_conflict_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty recovery decision history required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independent recovery history anchors required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent recovery genesis mismatch');
 assert.ok(isSha(pins.head_sha256),'Missing independently pinned latest recovery history head');
 assert.ok(Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Invalid independently pinned rollback floor sequence');
 assert.ok(isSha(pins.floor_sha256),'Missing independently pinned rollback floor hash');
 assert.ok(external_decision_pins&&Object.getPrototypeOf(external_decision_pins)===Object.prototype,
  'Independent original recovery decision pin registry required');
 assert.ok(Array.isArray(external_conflict_observations)&&external_conflict_observations.length<=128,
  'Independent conflicting decision observations required');
 const observations=new Map();
 for(const obs of external_conflict_observations){
  assert.ok(obs&&Object.getPrototypeOf(obs)===Object.prototype,
   'Malformed independent conflicting decision observation');
  assert.match(obs.recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid observed recovery ID');
  assert.ok(isSha(obs.decision_sha256),'Invalid independently observed decision digest');
  const previous=observations.get(obs.recovery_id);
  assert.ok(!previous||previous===obs.decision_sha256,
   'Independent sources report conflicting recovery decisions');
  observations.set(obs.recovery_id,obs.decision_sha256);
 }
 let previous=GENESIS_SHA256,floorFound=false;
 const spent=new Set(),idDigests=new Map(),snapshotChoices=new Map(),verified=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Missing historical recovery record');
  assert.equal(entry.sequence,i+1,'Recovery history gap, reorder or replay');
  assert.equal(entry.previous_sha256,previous,'Recovery history predecessor hash mismatch');
  const original=entry.decision;
  assert.deepEqual(Object.keys(original).sort(),
   ['directory','anchors','trust','recovery_id','attestations','independent_recovery_witnesses','expected_snapshot_sha256'].sort(),
   'Unexpected original decision evidence fields');
  const id=original.recovery_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid historical recovery ID');
  assert.ok(!spent.has(id),'Recovery decision ID replay');
  assert.ok(Object.hasOwn(external_decision_pins,id),'Missing original external decision pin');
  const expected=external_decision_pins[id];
  assert.ok(isSha(expected),'Malformed external recovery decision digest');
  const outcome=verifyRecovery({...original,spent_recovery_ids:[...spent]});
  assert.equal(outcome.authorization,'DENY');assert.equal(outcome.release_approved,false);
  assert.equal(outcome.decision_sha256,expected,'Original recovery decision external pin mismatch');
  const observed=observations.get(id);
  assert.ok(!observed||observed===outcome.decision_sha256,
   'Conflicting externally witnessed recovery decision');
  // A single immutable original snapshot cannot have contradictory lock/decision
  // interpretations across the independently recorded history.
  const snapshotKey=outcome.snapshot_sha256+':'+outcome.ledger_head_sha256;
  const prior=snapshotChoices.get(snapshotKey);
  if(prior)assert.equal(prior,outcome.decision,
   'Contradictory recovery disposition for identical snapshot and ledger head');
  snapshotChoices.set(snapshotKey,outcome.decision);
  const oldDigest=idDigests.get(id);
  assert.ok(!oldDigest||oldDigest===outcome.decision_sha256,'Recovery decision split view');
  idDigests.set(id,outcome.decision_sha256);spent.add(id);
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Externally pinned recovery floor differs from history');
   floorFound=true;
  }
  verified.push(Object.freeze({sequence:entry.sequence,recovery_id:id,
   decision:outcome.decision,decision_sha256:outcome.decision_sha256,entry_sha256:digest}));
  previous=digest;
 }
 assert.equal(previous,pins.head_sha256,'Externally pinned recovery latest head mismatch');
 assert.ok(floorFound,'Recovery history shorter than independent rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-recovery-decision-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  record_count:verified.length,records:Object.freeze(verified),
  verified_review_only:true,authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyRecoveryHistory};
