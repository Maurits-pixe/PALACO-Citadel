'use strict';
// v7.142: archived recovery observations, verified offline without source directories.
// Historical lock bytes establish an attested observation, not current lock state.
// Independent anchors must come from outside the archive.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyTransportLedger}=require('./github-proof-v7139-transport-attestation-ledger.cjs');
const {SCHEMA,MAX_BYTES,snapshotText}=require('./github-proof-v7140-atomic-transport-ledger.cjs');
const {MAX_LOCK_BYTES,verifySignedRecoveryObservation}=require('./github-proof-v7141-independent-crash-attestation.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-HISTORICAL-CRASH-RECOVERY-LEDGER-V7142\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
const MAX_ENTRIES=64,MAX_TOTAL_BYTES=128*1024*1024;
function plain(o){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain historical recovery record required');}
function fields(o,keys){plain(o);assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected historical recovery fields');}
function validateEntry(entry){
 fields(entry,['sequence','previous_sha256','evidence']);
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1&&entry.sequence<=MAX_ENTRIES,'Invalid historical recovery sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid historical recovery predecessor');
 const ev=entry.evidence;fields(ev,['snapshot_bytes','lock_bytes_base64','payload','witnesses','attestations']);
 assert.ok(typeof ev.snapshot_bytes==='string'&&ev.snapshot_bytes.length>0&&ev.snapshot_bytes.length<=MAX_BYTES,'Bounded archived snapshot required');
 const count=Buffer.byteLength(ev.snapshot_bytes);
 assert.ok(count<=MAX_BYTES,'Archived snapshot byte budget exceeded');
 const encoded=ev.lock_bytes_base64;
 if(encoded===null)return {count,lock:{present:false,sha256:null,byte_count:0}};
 assert.ok(typeof encoded==='string'&&encoded.length<=4*Math.ceil(MAX_LOCK_BYTES/3),'Bounded archived lock required');
 const bytes=Buffer.from(encoded,'base64');
 assert.ok(bytes.length<=MAX_LOCK_BYTES&&bytes.toString('base64')===encoded,'Noncanonical archived lock encoding');
 return {count:count+bytes.length,lock:{present:true,sha256:sha(bytes),byte_count:bytes.length}};
}
function entryDigest(entry){validateEntry(entry);return sha(DOMAIN+canonical(entry));}
function archivedObservation(ev,anchor,lock){
 fields(anchor,['storage_id','snapshot_sha256','pins','trust','witness_pins','recovery_sha256']);
 assert.ok(isId(anchor.storage_id)&&isSha(anchor.snapshot_sha256)&&isSha(anchor.recovery_sha256),'Independent recovery identity and digests required');
 assert.equal(sha(ev.snapshot_bytes),anchor.snapshot_sha256,'Archived snapshot differs from independent SHA');
 const parsed=JSON.parse(ev.snapshot_bytes);
 fields(parsed,['schema','entries']);
 assert.equal(parsed.schema,SCHEMA,'Invalid archived transport snapshot schema');
 assert.equal(snapshotText(parsed.entries),ev.snapshot_bytes,'Non-exact archived transport snapshot encoding');
 plain(anchor.trust);
 const verified=verifyTransportLedger({entries:parsed.entries,pins:anchor.pins,
  external_attestation_pins:anchor.trust.external_attestation_pins,
  external_witness_rosters:anchor.trust.external_witness_rosters,
  external_observations:anchor.trust.external_observations});
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 return {stored:{entries:parsed.entries,verified,snapshot_sha256:anchor.snapshot_sha256},lock};
}
function verifyHistoricalRecoveryLedger({entries,pins,external_recovery_anchors,external_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded nonempty recovery history required');
 fields(pins,['genesis_sha256','head_sha256','floor_sequence','floor_sha256']);
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent historical recovery genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1&&pins.floor_sequence<=MAX_ENTRIES,'Invalid independent recovery head/floor');
 plain(external_recovery_anchors);
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded external recovery observations required');
 const observed=new Map();
 for(const o of external_observations){
  fields(o,['recovery_id','recovery_sha256']);
  assert.ok(isId(o.recovery_id)&&isSha(o.recovery_sha256),'Invalid external historical recovery observation');
  assert.ok(!observed.has(o.recovery_id)||observed.get(o.recovery_id)===o.recovery_sha256,'Historical recovery split view');
  observed.set(o.recovery_id,o.recovery_sha256);
 }
 let previous=GENESIS_SHA256,floorSeen=false,total=0;
 const spent=new Set(),reports=[],historicallyLocked=new Set();
 for(let i=0;i<entries.length;i++){
  const entry=entries[i],{count,lock}=validateEntry(entry),ev=entry.evidence;
  total+=count;assert.ok(total<=MAX_TOTAL_BYTES,'Aggregate archived recovery byte budget exceeded');
  assert.equal(entry.sequence,i+1,'Historical recovery gap or reordering');
  assert.equal(entry.previous_sha256,previous,'Historical recovery predecessor mismatch');
  const id=ev.payload?.recovery_id;
  assert.ok(isId(id),'Invalid original recovery ID');
  assert.ok(!spent.has(id),'Historical recovery ID replay');
  assert.ok(Object.hasOwn(external_recovery_anchors,id),'Missing independent recovery anchor');
  const anchor=external_recovery_anchors[id],observation=archivedObservation(ev,anchor,lock);
  const r=verifySignedRecoveryObservation({observation,payload:ev.payload,witnesses:ev.witnesses,attestations:ev.attestations,
   external_storage_id:anchor.storage_id,external_recovery_id:id,external_witness_pins:anchor.witness_pins,
   external_recovery_sha256:anchor.recovery_sha256,spent_ids:[...spent],
   external_observations:external_observations.filter(o=>o.recovery_id===id)});
  assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent recovery rollback floor mismatch');floorSeen=true;
  }
  if(r.lock_present)historicallyLocked.add(r.storage_id);
  reports.push(Object.freeze({sequence:entry.sequence,recovery_id:id,storage_id:r.storage_id,
   recovery_sha256:r.recovery_sha256,snapshot_sha256:r.snapshot_sha256,transport_head_sha256:r.head_sha256,
   lock_present:r.lock_present,lock_sha256:r.lock_sha256,lock_byte_count:r.lock_byte_count,entry_sha256:digest,
   lock_clearance_approved:false}));
  previous=digest;spent.add(id);
 }
 assert.ok(floorSeen,'Historical recovery below independent rollback floor');
 assert.equal(previous,pins.head_sha256,'Independent latest recovery ledger head mismatch');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-historical-crash-recovery-ledger/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  recovery_count:reports.length,recoveries:Object.freeze(reports),archived_byte_count:total,
  historically_locked_storage_ids:Object.freeze([...historicallyLocked]),current_lock_state_verified:false,
  review_only_verified:true,authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,MAX_ENTRIES,MAX_TOTAL_BYTES,entryDigest,verifyHistoricalRecoveryLedger};
