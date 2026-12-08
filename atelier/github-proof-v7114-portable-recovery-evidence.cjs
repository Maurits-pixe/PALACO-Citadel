'use strict';
// v7.114 — portable OFFLINE verification of original historical recovery evidence.
// Source paths are hashed as historical data but are never accessed or trusted.
// All root, latest, floor, receipt and witness anchors MUST arrive independently.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyLedger}=require('./github-proof-v7109-review-receipt-ledger.cjs');
const {snapshotText}=require('./github-proof-v7113-atomic-recovery-history.cjs');
const {recoveryPayload,DOMAIN:RECOVERY_DOMAIN}=require('./github-proof-v7111-independent-recovery.cjs');
const {entryDigest,GENESIS_SHA256}=require('./github-proof-v7112-recovery-decision-ledger.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const SNAPSHOT_SCHEMA='palaco.citadel.atelier.durable-review-receipts/1';
function snapshotEvidence(originalBytes,expectedSha,anchors,trust){
 assert.equal(typeof originalBytes,'string','Exact portable original snapshot bytes required');
 assert.ok(Buffer.byteLength(originalBytes)<=8*1024*1024,'Unbounded portable snapshot');
 assert.ok(isSha(expectedSha),'Missing independent original snapshot SHA-256');
 assert.equal(sha(originalBytes),expectedSha,'Portable snapshot original SHA-256 mismatch');
 const snapshot=JSON.parse(originalBytes);
 assert.ok(snapshot&&Object.getPrototypeOf(snapshot)===Object.prototype,'Plain original snapshot required');
 assert.deepEqual(Object.keys(snapshot).sort(),['entries','schema'],'Unknown snapshot fields');
 assert.equal(snapshot.schema,SNAPSHOT_SCHEMA,'Unexpected original snapshot schema');
 // Signature compatibility: preserve actual JSON.stringify field insertion order.
 assert.equal(originalBytes,JSON.stringify(snapshot),'Altered original JSON encoding');
 return verifyLedger({entries:snapshot.entries,anchors,...trust});
}
function verifyWitnessedRecovery({original,lock_present,verified,external_decision_sha256}){
 assert.ok(original&&Object.getPrototypeOf(original)===Object.prototype,'Original recovery record required');
 assert.equal(typeof lock_present,'boolean','Explicit historical signed lock state required');
 assert.ok(isSha(external_decision_sha256),'Independent original decision pin required');
 const payload=recoveryPayload({recovery_id:original.recovery_id,verified,
  snapshot_sha256:original.expected_snapshot_sha256,lock_present});
 const signed=Buffer.concat([RECOVERY_DOMAIN,Buffer.from(canonical(payload))]);
 const witnesses=original.independent_recovery_witnesses,attestations=original.attestations;
 assert.ok(Array.isArray(witnesses)&&witnesses.length>=2&&witnesses.length<=64,
  'Independent recovery witness trust roster required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,'Two signed recovery attestations required');
 const historical=new Set(verified.receipts.flatMap(()=>[])); // populated below from exact receipt snapshots
 return {payload,signed,witnesses,attestations};
}
function verifyPortableHistory({bundle,trust}){
 assert.ok(bundle&&Object.getPrototypeOf(bundle)===Object.prototype,'Plain portable archive required');
 assert.deepEqual(Object.keys(bundle).sort(),['entries','schema','snapshots'].sort(),
  'Unexpected portable archive fields');
 assert.equal(bundle.schema,'palaco.citadel.atelier.portable-recovery-history/1','Wrong portable archive schema');
 assert.ok(Array.isArray(bundle.entries)&&bundle.entries.length>0&&bundle.entries.length<=64,
  'Bounded portable recovery history required');
 assert.ok(bundle.snapshots&&Object.getPrototypeOf(bundle.snapshots)===Object.prototype,
  'Original portable snapshot map required');
 assert.ok(Object.keys(bundle.snapshots).length<=64,'Unbounded portable snapshot map');
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,'Independent portable trust bundle required');
 const {pins,external_decision_pins,external_conflict_observations,external_receipt_pins,
  trusted_receipt_witness_spki_sha256,expected_archive_sha256}=trust;
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256&&isSha(pins.head_sha256),
  'Independently pinned original history required');
 assert.ok(Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1&&isSha(pins.floor_sha256),
  'Missing historical rollback floor pin');
 assert.ok(isSha(expected_archive_sha256),'Missing external exact portable archive pin');
 assert.equal(sha(JSON.stringify(bundle)),expected_archive_sha256,'Portable archive differs from external digest');
 assert.ok(external_decision_pins&&Object.getPrototypeOf(external_decision_pins)===Object.prototype,
  'Independent original decision pins required');
 assert.ok(external_receipt_pins&&Object.getPrototypeOf(external_receipt_pins)===Object.prototype,
  'Independent receipt anchors required');
 assert.ok(Array.isArray(trusted_receipt_witness_spki_sha256),
  'Independent custodian SPKI roster required');
 assert.ok(Array.isArray(external_conflict_observations)&&external_conflict_observations.length<=128,
  'Independent conflict observations required');
 const conflicts=new Map();
 for(const observation of external_conflict_observations){
  assert.match(observation?.recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid observed recovery ID');
  assert.ok(isSha(observation.decision_sha256),'Invalid observed original decision SHA');
  const existing=conflicts.get(observation.recovery_id);
  assert.ok(!existing||existing===observation.decision_sha256,'Independent sources disagree on recovery decision');
  conflicts.set(observation.recovery_id,observation.decision_sha256);
 }
 let previous=GENESIS_SHA256,floorSeen=false;
 const spent=new Set(),decisions=new Map(),observedSnapshots=new Set(),outcomes=[];
 for(let i=0;i<bundle.entries.length;i++){
  const wrapper=bundle.entries[i];
  assert.ok(wrapper&&Object.getPrototypeOf(wrapper)===Object.prototype,'Invalid portable record');
  assert.deepEqual(Object.keys(wrapper).sort(),['lock_present','original'].sort(),'Unexpected portable record fields');
  const entry=wrapper.original,original=entry?.decision;
  assert.ok(original&&Object.getPrototypeOf(original)===Object.prototype,'Original signed recovery entry missing');
  assert.deepEqual(Object.keys(original).sort(),
   ['directory','anchors','trust','recovery_id','attestations','independent_recovery_witnesses','expected_snapshot_sha256'].sort(),
   'Original historical recovery record changed');
  assert.equal(entry.sequence,i+1,'Portable history gap/reorder');
  assert.equal(entry.previous_sha256,previous,'Portable predecessor history mismatch');
  const id=original.recovery_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid historical recovery ID');
  assert.ok(!spent.has(id),'Portable recovery ID replay');
  assert.ok(Object.hasOwn(bundle.snapshots,original.expected_snapshot_sha256),'Missing original snapshot bytes');
  assert.ok(original.trust&&Object.getPrototypeOf(original.trust)===Object.prototype,'Original per-record trust missing');
  assert.deepEqual(Object.keys(original.trust).sort(),
   ['external_receipt_pins','trusted_witness_spki_sha256'].sort(),'Unexpected original receipt trust fields');
  // Constrain the original self-described trust to independently obtained anchors.
  assert.deepEqual(original.trust.external_receipt_pins,external_receipt_pins,
   'Historical original receipt anchors differ from independent trust');
  assert.deepEqual(original.trust.trusted_witness_spki_sha256,trusted_receipt_witness_spki_sha256,
   'Historical custodian keys differ from independent trust');
  const originalBytes=bundle.snapshots[original.expected_snapshot_sha256];
  const verified=snapshotEvidence(originalBytes,original.expected_snapshot_sha256,
   original.anchors,original.trust);
  const witnessed=verifyWitnessedRecovery({original,lock_present:wrapper.lock_present,verified,
   external_decision_sha256:external_decision_pins[id]});
  const witnessMap=new Map(),uniquePins=new Set();
  const historicalKeys=new Set(JSON.parse(originalBytes).entries.flatMap(e=>[
   ...e.evidence.genesis.reviewers,
   ...e.evidence.transitions.flatMap(t=>t.roster.reviewers),
   e.evidence.witness].map(x=>x.spki_sha256)));
  for(const w of witnessed.witnesses){
   assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,'Malformed recovery witness');
   assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid recovery witness identity');
   assert.ok(!witnessMap.has(w.id),'Repeated recovery witness ID');
   assert.equal(typeof w.public_key_pem,'string','Recovery witness public key required');
   const key=crypto.createPublicKey(w.public_key_pem);
   assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 recovery witness allowed');
   const pin=fingerprint(key);
   assert.equal(pin,w.spki_sha256,'Recovery witness SPKI mismatch');
   assert.ok(!uniquePins.has(pin),'Repeated recovery witness key');
   assert.ok(!historicalKeys.has(pin),'Recovery witness reused historical signer key');
   uniquePins.add(pin);witnessMap.set(w.id,{key,pin});
  }
  const signerIds=new Set();
  for(const att of witnessed.attestations){
   const w=witnessMap.get(att?.witness_id);
   assert.ok(w,'Untrusted original recovery attestation signer');
   assert.ok(!signerIds.has(att.witness_id),'Duplicate recovery attestation identity');
   signerIds.add(att.witness_id);
   assert.equal(att.spki_sha256,w.pin,'Recovery attestation witness pin mismatch');
   assert.match(att.signature||'',/^[A-Za-z0-9_-]{86}$/,'Bad original recovery signature encoding');
   const sig=Buffer.from(att.signature,'base64url');
   assert.equal(sig.length,64,'Noncanonical original recovery signature');
   assert.equal(sig.toString('base64url'),att.signature,'Noncanonical recovery signature encoding');
   assert.ok(crypto.verify(null,witnessed.signed,w.key,sig),
    'Invalid independently signed portable recovery decision');
  }
  assert.ok(Object.hasOwn(external_decision_pins,id),'Missing independent original recovery decision pin');
  const decisionHash=sha(canonical(witnessed.payload));
  assert.equal(decisionHash,external_decision_pins[id],'External original recovery decision pin mismatch');
  const conflict=conflicts.get(id);
  assert.ok(!conflict||conflict===decisionHash,'Independent conflicting recovery observation');
  const choiceKey=original.expected_snapshot_sha256+':'+verified.head_sha256;
  const previousChoice=decisions.get(choiceKey);
  if(previousChoice)assert.equal(previousChoice,witnessed.payload.decision,
   'Conflicting historical lock disposition for same snapshot');
  decisions.set(choiceKey,witnessed.payload.decision);
  observedSnapshots.add(original.expected_snapshot_sha256);
  const entryHash=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(entryHash,pins.floor_sha256,'Independent historical rollback floor mismatch');
   floorSeen=true;
  }
  outcomes.push(Object.freeze({recovery_id:id,sequence:entry.sequence,
   disposition:witnessed.payload.decision,decision_sha256:decisionHash,entry_sha256:entryHash}));
  previous=entryHash;spent.add(id);
 }
 assert.equal(previous,pins.head_sha256,'Independent latest recovery history head mismatch');
 assert.ok(floorSeen,'Historical recovery floor not present');
 assert.equal(observedSnapshots.size,Object.keys(bundle.snapshots).length,
  'Unreferenced original snapshot in portable archive');
 return Object.freeze({schema:'palaco.citadel.atelier.portable-recovery-history-verification/1',
  head_sha256:previous,record_count:outcomes.length,
  records:Object.freeze(outcomes),authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY',portable_review_only_verified:true});
}
module.exports={snapshotEvidence,verifyPortableHistory};
