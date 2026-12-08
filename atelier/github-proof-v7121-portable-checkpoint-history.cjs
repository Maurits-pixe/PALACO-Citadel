'use strict';
// v7.121 — pure in-memory, offline historical checkpoint/custody proof verifier.
// All original paths in historical evidence are opaque hashed provenance only.
// No filesystem or network access. Independent trust/pins must be provided separately.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyTransferHistory}=require('./github-proof-v7116-transfer-custody-ledger.cjs');
const {payloadFor,keysFor,verifySignatures}=require('./github-proof-v7118-signed-checkpoint-handoff.cjs');
const {entryDigest,GENESIS_SHA256}=require('./github-proof-v7119-checkpoint-succession-ledger.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const SCHEMA='palaco.citadel.atelier.portable-signed-checkpoint-history/1';
const SNAPSHOT_SCHEMA='palaco.citadel.atelier.stored-transfer-custody/1';
function decodeSnapshot(bytes,expected){
 assert.equal(typeof bytes,'string','Exact historical custody snapshot bytes required');
 assert.ok(Buffer.byteLength(bytes)>0&&Buffer.byteLength(bytes)<=8*1024*1024,
  'Unbounded or empty historical custody snapshot');
 assert.ok(isSha(expected)&&sha(bytes)===expected,'Historical custody snapshot SHA mismatch');
 const snapshot=JSON.parse(bytes);
 assert.ok(snapshot&&Object.getPrototypeOf(snapshot)===Object.prototype,
  'Plain historical custody snapshot required');
 assert.deepEqual(Object.keys(snapshot).sort(),['entries','schema'],'Unexpected custody snapshot fields');
 assert.equal(snapshot.schema,SNAPSHOT_SCHEMA,'Unexpected historical custody snapshot schema');
 assert.equal(JSON.stringify(snapshot),bytes,'Historical custody snapshot byte encoding changed');
 assert.ok(Array.isArray(snapshot.entries),'Historical custody snapshot entries required');
 return snapshot;
}
function historicalPins(snapshot){
 const pins=new Set();
 for(const entry of snapshot.entries){
  const ev=entry.evidence;
  for(const raw of Object.values(ev.bundle.snapshots)){
   const original=JSON.parse(raw);
   for(const record of original.entries){
    pins.add(record.evidence.witness.spki_sha256);
    for(const reviewer of record.evidence.genesis.reviewers)pins.add(reviewer.spki_sha256);
    for(const transition of record.evidence.transitions)
     for(const reviewer of transition.roster.reviewers)pins.add(reviewer.spki_sha256);
   }
  }
  for(const item of ev.bundle.entries)
   for(const signer of item.original.decision.independent_recovery_witnesses)
    pins.add(signer.spki_sha256);
  for(const custodian of ev.independent_custodians)pins.add(custodian.spki_sha256);
 }
 return pins;
}
function verifyPortableCheckpointHistory({archive,trust}){
 assert.ok(archive&&Object.getPrototypeOf(archive)===Object.prototype,'Plain portable history archive required');
 assert.deepEqual(Object.keys(archive).sort(),['custody_snapshots','entries','schema'],
  'Unexpected portable checkpoint archive fields');
 assert.equal(archive.schema,SCHEMA,'Unexpected portable checkpoint archive schema');
 assert.ok(Array.isArray(archive.entries)&&archive.entries.length>=1&&archive.entries.length<=64,
  'Bounded nonempty portable checkpoint succession history required');
 assert.ok(archive.custody_snapshots&&Object.getPrototypeOf(archive.custody_snapshots)===Object.prototype,
  'Portable original custody snapshots required');
 assert.ok(Object.keys(archive.custody_snapshots).length>=1&&
  Object.keys(archive.custody_snapshots).length<=64,'Bounded original custody snapshots required');
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,'Independent portable checkpoint trust required');
 const {pins,external_checkpoint_pins,independent_checkpoint_observer_rosters,
  external_checkpoint_observations,custody_trust_by_snapshot_sha256,expected_archive_sha256}=trust;
 assert.ok(isSha(expected_archive_sha256),'Independent original portable archive digest required');
 const archiveBytes=JSON.stringify(archive);
 assert.ok(Buffer.byteLength(archiveBytes)<=8*1024*1024,'Portable checkpoint archive exceeds storage bound');
 assert.equal(sha(archiveBytes),expected_archive_sha256,'Portable checkpoint archive digest differs from external anchor');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,'Independent succession ledger anchors required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent historical succession genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&
  Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Independent succession head and floor anchors required');
 assert.ok(external_checkpoint_pins&&Object.getPrototypeOf(external_checkpoint_pins)===Object.prototype,
  'Independent original checkpoint digest anchors required');
 assert.ok(independent_checkpoint_observer_rosters&&
  Object.getPrototypeOf(independent_checkpoint_observer_rosters)===Object.prototype,
  'Independent historical observer rosters required');
 assert.ok(custody_trust_by_snapshot_sha256&&
  Object.getPrototypeOf(custody_trust_by_snapshot_sha256)===Object.prototype,
  'Independent historical custody source trust required');
 assert.ok(Array.isArray(external_checkpoint_observations)&&
  external_checkpoint_observations.length<=128,'Independent checkpoint observations required');
 const observations=new Map();
 for(const obs of external_checkpoint_observations){
  assert.ok(Number.isSafeInteger(obs?.checkpoint_sequence)&&obs.checkpoint_sequence>=1,
   'Invalid externally observed checkpoint sequence');
  assert.ok(isSha(obs.checkpoint_sha256),'Invalid observed checkpoint SHA');
  const previous=observations.get(obs.checkpoint_sequence);
  assert.ok(!previous||previous===obs.checkpoint_sha256,'Contradictory independent checkpoint observations');
  observations.set(obs.checkpoint_sequence,obs.checkpoint_sha256);
 }
 let previous=GENESIS_SHA256,floorSeen=false,last=null;
 const usedSnapshots=new Set(),reports=[];
 for(let i=0;i<archive.entries.length;i++){
  const entry=archive.entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Original checkpoint entry required');
  assert.deepEqual(Object.keys(entry).sort(),['evidence','previous_sha256','sequence'],
   'Unexpected portable checkpoint entry fields');
  assert.equal(entry.sequence,i+1,'Portable checkpoint succession gap or reorder');
  assert.equal(entry.previous_sha256,previous,'Portable checkpoint predecessor entry digest mismatch');
  const ev=entry.evidence,oldSeq=ev?.previous_checkpoint?.checkpoint_sequence,
   nextSeq=ev?.next_checkpoint?.checkpoint_sequence;
  assert.ok(Number.isSafeInteger(oldSeq)&&oldSeq>=1&&nextSeq===oldSeq+1,
   'Invalid original checkpoint succession sequence');
  const oldKey=String(oldSeq),nextKey=String(nextSeq);
  assert.ok(Object.hasOwn(external_checkpoint_pins,oldKey)&&
   Object.hasOwn(external_checkpoint_pins,nextKey),'Missing independent original checkpoint anchor');
  assert.ok(Object.hasOwn(independent_checkpoint_observer_rosters,oldKey)&&
   Object.hasOwn(independent_checkpoint_observer_rosters,nextKey),
   'Missing independently pinned original witness generation');
  assert.equal(ev.external_previous_checkpoint_sha256,external_checkpoint_pins[oldKey],
   'Historical predecessor differs from independently pinned original');
  assert.equal(ev.external_next_checkpoint_sha256,external_checkpoint_pins[nextKey],
   'Historical successor differs from independently pinned original');
  assert.deepEqual(ev.external_previous_observer_pins,independent_checkpoint_observer_rosters[oldKey],
   'Historical predecessor observer generation differs from independent trust');
  assert.deepEqual(ev.external_next_observer_pins,independent_checkpoint_observer_rosters[nextKey],
   'Historical successor observer generation differs from independent trust');
  if(last){
   assert.deepEqual(ev.previous_checkpoint,last.checkpoint,
    'Historical checkpoint predecessor payload split view');
   assert.deepEqual(ev.previous_signatures,last.signatures,
    'Historical checkpoint predecessor signatures split view');
   assert.deepEqual(ev.external_previous_observer_pins,last.observer_pins,
    'Historical checkpoint predecessor observer roster split view');
  }
  const snapshotSha=ev.next_checkpoint.snapshot_sha256;
  assert.ok(Object.hasOwn(archive.custody_snapshots,snapshotSha),
   'Missing exact original custody snapshot bytes');
  assert.ok(Object.hasOwn(custody_trust_by_snapshot_sha256,snapshotSha),
   'Missing independent original custody snapshot trust');
  const independentCustody=custody_trust_by_snapshot_sha256[snapshotSha];
  assert.ok(independentCustody&&Object.getPrototypeOf(independentCustody)===Object.prototype,
   'Malformed independent custody snapshot trust');
  const {pins:custodyPins,external_transfer_proof_pins,independent_custodian_rosters,
   external_transfer_observations}=independentCustody;
  assert.deepEqual(ev.pins,custodyPins,'Custody pins differ from independently pinned original');
  assert.deepEqual(ev.external_transfer_proof_pins,external_transfer_proof_pins,
   'Original transfer proofs differ from independently pinned original');
  assert.deepEqual(ev.independent_custodian_rosters,independent_custodian_rosters,
   'Original custodian rosters differ from independent trust');
  assert.deepEqual(ev.external_transfer_observations,external_transfer_observations,
   'Original custody observations differ from independent trust');
  const snapshot=decodeSnapshot(archive.custody_snapshots[snapshotSha],snapshotSha);
  const verified=verifyTransferHistory({entries:snapshot.entries,pins:custodyPins,
   external_transfer_proof_pins,independent_custodian_rosters,external_transfer_observations});
  assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
  assert.equal(ev.next_checkpoint.head_sha256,verified.head_sha256,
   'Historical checkpoint custody head differs from source proof');
  assert.equal(ev.next_checkpoint.floor_sequence,verified.floor_sequence,
   'Historical checkpoint custody floor differs from source proof');
  assert.equal(ev.next_checkpoint.floor_sha256,verified.floor_sha256,
   'Historical checkpoint custody floor digest differs from source proof');
  assert.deepEqual(ev.previous_checkpoint,payloadFor(ev.previous_checkpoint),
   'Malformed signed predecessor checkpoint');
  assert.deepEqual(ev.next_checkpoint,payloadFor(ev.next_checkpoint),
   'Malformed signed successor checkpoint');
  assert.equal(ev.previous_checkpoint.floor_sequence,ev.next_checkpoint.floor_sequence,
   'Historical checkpoint rollback floor changed');
  assert.equal(ev.previous_checkpoint.floor_sha256,ev.next_checkpoint.floor_sha256,
   'Historical checkpoint rollback floor SHA changed');
  const oldDigest=sha(canonical({payload:ev.previous_checkpoint,signatures:ev.previous_signatures}));
  assert.equal(oldDigest,ev.external_previous_checkpoint_sha256,
   'Original signed predecessor checkpoint digest mismatch');
  assert.equal(ev.next_checkpoint.previous_checkpoint_sha256,oldDigest,
   'Historical checkpoint signed predecessor link broken');
  const newDigest=sha(canonical({payload:ev.next_checkpoint,signatures:ev.next_signatures}));
  assert.equal(newDigest,ev.external_next_checkpoint_sha256,
   'Original signed successor checkpoint digest mismatch');
  const historical=historicalPins(snapshot);
  const oldRoster=keysFor(ev.previous_observers,ev.external_previous_observer_pins,historical);
  const nextRoster=keysFor(ev.next_observers,ev.external_next_observer_pins,historical);
  verifySignatures(ev.previous_checkpoint,ev.previous_signatures,oldRoster);
  verifySignatures(ev.next_checkpoint,ev.next_signatures,nextRoster);
  verifySignatures(ev.next_checkpoint,ev.successor_approvals,oldRoster);
  for(const [sequence,digest] of [[oldSeq,oldDigest],[nextSeq,newDigest]]){
   const observed=observations.get(sequence);
   assert.ok(!observed||observed===digest,'Conflicting independent historical checkpoint observation');
  }
  const recordSha=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(recordSha,pins.floor_sha256,'Independent historical checkpoint succession floor mismatch');
   floorSeen=true;
  }
  usedSnapshots.add(snapshotSha);
  reports.push(Object.freeze({sequence:entry.sequence,
   checkpoint_sequence:nextSeq,checkpoint_sha256:newDigest,
   entry_sha256:recordSha,independent_signatures_verified:6}));
  last={checkpoint:ev.next_checkpoint,signatures:ev.next_signatures,
   observer_pins:ev.external_next_observer_pins};
  previous=recordSha;
 }
 assert.equal(previous,pins.head_sha256,'Independent latest portable checkpoint succession head mismatch');
 assert.ok(floorSeen,'Historical portable checkpoint succession below independent floor');
 assert.equal(usedSnapshots.size,Object.keys(archive.custody_snapshots).length,
  'Unreferenced custody snapshot in portable history');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-checkpoint-history/1',
  head_sha256:previous,transition_count:reports.length,
  transitions:Object.freeze(reports),portable_review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={SCHEMA,decodeSnapshot,verifyPortableCheckpointHistory};
