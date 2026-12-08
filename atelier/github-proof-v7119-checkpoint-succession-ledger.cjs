'use strict';
// v7.119 — read-only, bounded historical checkpoint succession register.
// Every historical custody snapshot must remain independently available.
// Trust pins, old/new observer SPKI, and conflicting views come from outside.
// No keys are issued, no ledger is written, and all authority remains DENY.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyCheckpointHandoff}=require('./github-proof-v7118-signed-checkpoint-handoff.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-CHECKPOINT-SUCCESSION-LEDGER-V7119\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const EVIDENCE_FIELDS=[
 'directory','pins','external_transfer_proof_pins','independent_custodian_rosters',
 'external_transfer_observations','previous_checkpoint','previous_observers',
 'previous_signatures','next_checkpoint','next_observers','next_signatures',
 'successor_approvals','external_previous_checkpoint_sha256',
 'external_next_checkpoint_sha256','external_previous_observer_pins',
 'external_next_observer_pins','external_checkpoint_observations'
].sort();
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,
  'Plain checkpoint succession entry required');
 assert.deepEqual(Object.keys(entry).sort(),
  ['evidence','previous_sha256','sequence'].sort(),'Unexpected checkpoint succession entry fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,
  'Invalid historical succession sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid historical succession predecessor hash');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,
  'Original checkpoint handoff evidence required');
 return sha(DOMAIN+canonical(entry));
}
function verifyCheckpointSuccessionHistory({entries,pins,external_checkpoint_pins,
 independent_checkpoint_observer_rosters,external_checkpoint_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty checkpoint succession ledger required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independent historical succession anchors required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent succession genesis mismatch');
 assert.ok(isSha(pins.head_sha256),'Missing independent latest succession head');
 assert.ok(Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Invalid independent succession rollback floor');
 assert.ok(isSha(pins.floor_sha256),'Missing independently pinned succession floor hash');
 assert.ok(external_checkpoint_pins&&Object.getPrototypeOf(external_checkpoint_pins)===Object.prototype,
  'Independent original checkpoint digest registry required');
 assert.ok(independent_checkpoint_observer_rosters&&
  Object.getPrototypeOf(independent_checkpoint_observer_rosters)===Object.prototype,
  'Independent historical observer roster registry required');
 assert.ok(Array.isArray(external_checkpoint_observations)&&
  external_checkpoint_observations.length<=128,
  'Independent checkpoint conflict observations required');
 const observations=new Map();
 for(const obs of external_checkpoint_observations){
  assert.ok(Number.isSafeInteger(obs?.checkpoint_sequence)&&obs.checkpoint_sequence>=1,
   'Invalid independently observed checkpoint sequence');
  assert.ok(isSha(obs.checkpoint_sha256),'Invalid externally observed checkpoint SHA-256');
  const current=observations.get(obs.checkpoint_sequence);
  assert.ok(!current||current===obs.checkpoint_sha256,
   'Independent sources report conflicting checkpoint successors');
  observations.set(obs.checkpoint_sequence,obs.checkpoint_sha256);
 }
 let previous=GENESIS_SHA256,priorSuccessor=null,priorSignatures=null,priorObserverPins=null,floorSeen=false;
 const usedSequences=new Set(),reports=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Missing historical succession entry');
  assert.equal(entry.sequence,i+1,'Checkpoint succession history gap or reordering');
  assert.equal(entry.previous_sha256,previous,'Checkpoint succession predecessor digest mismatch');
  const ev=entry.evidence;
  assert.ok(ev&&Object.getPrototypeOf(ev)===Object.prototype,'Original signed succession evidence missing');
  assert.deepEqual(Object.keys(ev).sort(),EVIDENCE_FIELDS,
   'Unexpected original checkpoint handoff fields');
  const oldSeq=ev.previous_checkpoint?.checkpoint_sequence;
  const newSeq=ev.next_checkpoint?.checkpoint_sequence;
  assert.ok(Number.isSafeInteger(oldSeq)&&oldSeq>=1&&newSeq===oldSeq+1,
   'Invalid original checkpoint sequence transition');
  assert.ok(!usedSequences.has(newSeq),'Checkpoint successor sequence replay');
  if(priorSuccessor){
   assert.deepEqual(ev.previous_checkpoint,priorSuccessor,
    'Historical checkpoint predecessor payload split view');
   assert.deepEqual(ev.previous_signatures,priorSignatures,
    'Historical checkpoint predecessor signatures split view');
   assert.deepEqual(ev.external_previous_observer_pins,priorObserverPins,
    'Historical checkpoint predecessor roster split view');
  }
  assert.ok(Object.hasOwn(external_checkpoint_pins,String(oldSeq)),
   'Missing independent predecessor checkpoint anchor');
  assert.ok(Object.hasOwn(external_checkpoint_pins,String(newSeq)),
   'Missing independent successor checkpoint anchor');
  assert.equal(ev.external_previous_checkpoint_sha256,external_checkpoint_pins[String(oldSeq)],
   'Historical predecessor checkpoint digest differs from independent pin');
  assert.equal(ev.external_next_checkpoint_sha256,external_checkpoint_pins[String(newSeq)],
   'Historical successor checkpoint digest differs from independent pin');
  assert.ok(Object.hasOwn(independent_checkpoint_observer_rosters,String(oldSeq)),
   'Missing independently pinned predecessor observer roster');
  assert.ok(Object.hasOwn(independent_checkpoint_observer_rosters,String(newSeq)),
   'Missing independently pinned successor observer roster');
  assert.deepEqual(ev.external_previous_observer_pins,
   independent_checkpoint_observer_rosters[String(oldSeq)],
   'Historical predecessor observer pins differ from independent roster');
  assert.deepEqual(ev.external_next_observer_pins,
   independent_checkpoint_observer_rosters[String(newSeq)],
   'Historical successor observer pins differ from independent roster');
  // Only independently supplied observations are passed through to v7.118.
  const verified=verifyCheckpointHandoff({...ev,
   external_checkpoint_observations});
  assert.equal(verified.authorization,'DENY');
  assert.equal(verified.release_approved,false);
  assert.equal(verified.checkpoint_sha256,external_checkpoint_pins[String(newSeq)],
   'Checkpoint successor not externally anchored');
  const observed=observations.get(newSeq);
  assert.ok(!observed||observed===verified.checkpoint_sha256,
   'Conflicting independently witnessed checkpoint successor');
  if(reports.length){
   assert.equal(verified.previous_checkpoint_sha256,
    reports[reports.length-1].checkpoint_sha256,
    'Succession witness chain not continuous');
  }
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent historical succession floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,
   checkpoint_sequence:newSeq,checkpoint_sha256:verified.checkpoint_sha256,
   previous_checkpoint_sha256:verified.previous_checkpoint_sha256,
   succession_entry_sha256:digest,
   old_signatures:verified.predecessor_signatures_verified,
   new_signatures:verified.successor_signatures_verified,
   old_quorum_handoff_approvals:verified.handoff_approvals_verified}));
  priorSuccessor=ev.next_checkpoint;priorSignatures=ev.next_signatures;
  priorObserverPins=ev.external_next_observer_pins;
  usedSequences.add(newSeq);previous=digest;
 }
 assert.equal(previous,pins.head_sha256,'Independent latest succession head mismatch');
 assert.ok(floorSeen,'Historical succession below independently pinned rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-checkpoint-succession-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  transition_count:reports.length,transitions:Object.freeze(reports),
  review_only_verified:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,verifyCheckpointSuccessionHistory};
