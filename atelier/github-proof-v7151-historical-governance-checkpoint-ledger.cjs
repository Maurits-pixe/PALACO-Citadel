'use strict';
// v7.151 — offline replay of every original v7.150 checkpoint and its bundle.
// The external latest checkpoint digest/floor authenticate the historical view.
// No live publication, clock, governance rotation or authority to clear locks.
const assert=require('node:assert/strict');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {MAX_BUNDLE_BYTES}=require('./github-proof-v7149-portable-revocation-archive.cjs');
const {GENESIS_SHA256,verifyGovernanceCheckpoint}=require('./github-proof-v7150-governance-archive-checkpoint.cjs');
const MAX_ENTRIES=16,MAX_TOTAL_BYTES=384*1024*1024;
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
function plain(o){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain checkpoint history record required');}
function fields(o,keys){plain(o);assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected checkpoint history fields');}
function twoPins(pins){
 assert.ok(Array.isArray(pins)&&pins.length===2&&pins.every(isSha)&&new Set(pins).size===2,'Two distinct historical governance pins required');
 return [...pins].sort();
}
function decode(encoded,remaining){
 assert.ok(typeof encoded==='string'&&encoded.length>0&&encoded.length<=4*Math.ceil(Math.min(MAX_BUNDLE_BYTES,remaining)/3),'Bounded historical bundle encoding required');
 const bytes=Buffer.from(encoded,'base64');
 assert.ok(bytes.length>0&&bytes.length<=MAX_BUNDLE_BYTES&&bytes.length<=remaining&&bytes.toString('base64')===encoded,'Noncanonical or oversized historical bundle encoding');
 return bytes;
}
function priorFor(r){
 return {sequence:r.sequence,checkpoint_sha256:r.checkpoint_sha256,archive_sha256:r.archive_sha256,
  custody_count:r.custody_count,revocation_count:r.revocation_count,
  succession_head_sha256:r.succession_head_sha256,revocation_head_sha256:r.revocation_head_sha256};
}
function verifyHistoricalGovernanceCheckpoints({entries,pins,external_checkpoint_anchors,external_governance_pins,external_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded nonempty checkpoint history required');
 fields(pins,['genesis_sha256','head_sha256','floor_sequence','floor_sha256']);
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent checkpoint genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1&&pins.floor_sequence<=MAX_ENTRIES,'Invalid independent checkpoint head/floor');
 const governance=twoPins(external_governance_pins);
 plain(external_checkpoint_anchors);
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded checkpoint history observations required');
 const byId=new Map(),bySeq=new Map();
 for(const o of external_observations){
  fields(o,['checkpoint_id','sequence','checkpoint_sha256']);
  assert.ok(isId(o.checkpoint_id)&&Number.isSafeInteger(o.sequence)&&o.sequence>=1&&isSha(o.checkpoint_sha256),'Invalid historical checkpoint observation');
  assert.ok(o.sequence<=entries.length,'Independent observation ahead of checkpoint history');
  const identity=canonical(o);
  assert.ok(!byId.has(o.checkpoint_id)||byId.get(o.checkpoint_id)===identity,'Historical checkpoint ID split view');
  assert.ok(!bySeq.has(o.sequence)||bySeq.get(o.sequence)===identity,'Historical checkpoint sequence split view');
  byId.set(o.checkpoint_id,identity);bySeq.set(o.sequence,identity);
 }
 let prior=null,head=GENESIS_SHA256,floorSeen=false,total=0;
 const spent=new Set(),reports=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];fields(entry,['bundle_bytes_base64','payload','witnesses','attestations']);
  const id=entry.payload?.checkpoint_id;
  assert.ok(isId(id)&&!spent.has(id),'Invalid or replayed historical checkpoint ID');
  assert.equal(entry.payload.sequence,i+1,'Checkpoint history gap or reordering');
  assert.equal(entry.payload.previous_checkpoint_sha256,head,'Historical checkpoint predecessor mismatch');
  assert.ok(Object.hasOwn(external_checkpoint_anchors,id),'Missing independent checkpoint anchor');
  const a=external_checkpoint_anchors[id];
  fields(a,['trust','witness_pins','checkpoint_sha256']);
  assert.deepEqual(twoPins(a.trust.external_governance_pins),governance,'Historical governance roster changed');
  const bytes=decode(entry.bundle_bytes_base64,MAX_TOTAL_BYTES-total);total+=bytes.length;
  const r=verifyGovernanceCheckpoint({bytes,trust:a.trust,payload:entry.payload,witnesses:entry.witnesses,
   attestations:entry.attestations,external_checkpoint_id:id,external_sequence:i+1,
   external_prior:prior,external_witness_pins:a.witness_pins,external_checkpoint_sha256:a.checkpoint_sha256,
   spent_ids:[...spent],external_observations});
  assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
  const identity=canonical({checkpoint_id:id,sequence:i+1,checkpoint_sha256:r.checkpoint_sha256});
  assert.ok(!byId.has(id)||byId.get(id)===identity,'Historical checkpoint observation mismatch');
  assert.ok(!bySeq.has(i+1)||bySeq.get(i+1)===identity,'Historical checkpoint position observation mismatch');
  head=r.checkpoint_sha256;
  if(i+1===pins.floor_sequence){assert.equal(head,pins.floor_sha256,'Independent checkpoint rollback floor mismatch');floorSeen=true;}
  reports.push(Object.freeze({...priorFor(r),checkpoint_id:id,bundle_sha256:r.bundle_sha256,
   next_handoff_blocked:r.next_handoff_blocked,independent_witnesses_verified:r.independent_witnesses_verified}));
  prior=priorFor(r);spent.add(id);
 }
 assert.ok(floorSeen,'Checkpoint history below independent rollback floor');
 assert.equal(head,pins.head_sha256,'Independent latest checkpoint head mismatch');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-historical-governance-checkpoints/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:head,floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  checkpoint_count:reports.length,archived_bundle_byte_count:total,archive_sha256:prior.archive_sha256,
  governance_pins:Object.freeze(governance),checkpoints:Object.freeze(reports),
  next_handoff_blocked:reports.at(-1).next_handoff_blocked,live_publication_verified:false,
  live_revocation_freshness_verified:false,current_lock_state_verified:false,physical_delivery_verified:false,
  review_only_verified:true,authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={GENESIS_SHA256,MAX_ENTRIES,MAX_TOTAL_BYTES,verifyHistoricalGovernanceCheckpoints};
