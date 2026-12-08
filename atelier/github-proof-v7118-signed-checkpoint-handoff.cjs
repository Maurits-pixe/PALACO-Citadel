'use strict';
// v7.118 — fail-closed read-only signed checkpoint succession.
// No key provisioning, external publication, lock clearance, merge or release.
// Trust anchors/observations MUST be independently obtained out-of-band.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {recover}=require('./github-proof-v7117-atomic-transfer-custody.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-CHECKPOINT-SUCCESSION-V7118\0','utf8');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function payloadFor({checkpoint_sequence,previous_checkpoint_sha256,head_sha256,
 floor_sequence,floor_sha256,snapshot_sha256,observer_pins}){
 assert.ok(Number.isSafeInteger(checkpoint_sequence)&&checkpoint_sequence>=1,
  'Invalid signed checkpoint sequence');
 assert.ok(isSha(previous_checkpoint_sha256),'Missing prior checkpoint digest');
 for(const [name,value] of Object.entries({head_sha256,floor_sha256,snapshot_sha256}))
  assert.ok(isSha(value),'Invalid checkpoint '+name);
 assert.ok(Number.isSafeInteger(floor_sequence)&&floor_sequence>=1,
  'Invalid checkpoint rollback floor');
 assert.ok(Array.isArray(observer_pins)&&observer_pins.length===2&&observer_pins.every(isSha),
  'Exactly two independent observer pins required');
 assert.equal(new Set(observer_pins).size,2,'Duplicate observer pin');
 return {schema:'palaco.citadel.atelier.signed-custody-checkpoint/1',
  checkpoint_sequence,previous_checkpoint_sha256,head_sha256,
  floor_sequence,floor_sha256,snapshot_sha256,observer_pins:[...observer_pins].sort(),
  scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function keysFor(roster,pins,historical){
 assert.ok(Array.isArray(roster)&&roster.length===2,'Exactly two observer identities required');
 assert.ok(Array.isArray(pins)&&pins.length===2&&pins.every(isSha),'Externally pinned observer roster required');
 const trusted=new Set(pins),keyMap=new Map(),seenPins=new Set();
 assert.equal(trusted.size,2,'Duplicate external observer key pins');
 for(const item of roster){
  assert.ok(item&&Object.getPrototypeOf(item)===Object.prototype,'Plain observer identity required');
  assert.match(item.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid observer identity');
  assert.ok(!keyMap.has(item.id),'Duplicate observer identity');
  assert.equal(typeof item.public_key_pem,'string','Missing observer key');
  const key=crypto.createPublicKey(item.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 observer keys permitted');
  const pin=fingerprint(key);
  assert.equal(item.spki_sha256,pin,'Observer SPKI pin mismatch');
  assert.ok(trusted.has(pin),'Observer key lacks independent pin');
  assert.ok(!seenPins.has(pin),'Repeated observer key');
  assert.ok(!historical.has(pin),'Observer overlaps a reviewer or archive custodian');
  seenPins.add(pin);keyMap.set(item.id,{key,pin});
 }
 assert.equal(seenPins.size,trusted.size,'Missing independently trusted observer');
 return keyMap;
}
function verifySignatures(payload,signatures,roster){
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Two signed checkpoint witnesses required');
 const data=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]),used=new Set();
 for(const sig of signatures){
  assert.ok(sig&&Object.getPrototypeOf(sig)===Object.prototype,'Invalid checkpoint signature');
  const observer=roster.get(sig.observer_id);
  assert.ok(observer,'Untrusted checkpoint signer');
  assert.ok(!used.has(sig.observer_id),'Repeated checkpoint signer');
  used.add(sig.observer_id);
  assert.equal(sig.spki_sha256,observer.pin,'Signed checkpoint witness pin mismatch');
  assert.match(sig.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid checkpoint signature encoding');
  const bytes=Buffer.from(sig.signature,'base64url');
  assert.equal(bytes.length,64,'Noncanonical checkpoint signature');
  assert.equal(bytes.toString('base64url'),sig.signature,'Noncanonical checkpoint encoding');
  assert.ok(crypto.verify(null,data,observer.key,bytes),'Invalid independent checkpoint signature');
 }
 assert.equal(used.size,2,'Incomplete signed checkpoint witness quorum');
}
function verifyCheckpointHandoff({directory,pins,external_transfer_proof_pins,
 independent_custodian_rosters,external_transfer_observations,previous_checkpoint,
 previous_observers,previous_signatures,next_checkpoint,next_observers,
 next_signatures,successor_approvals,external_previous_checkpoint_sha256,
 external_next_checkpoint_sha256,external_previous_observer_pins,
 external_next_observer_pins,external_checkpoint_observations}){
 const stored=recover({directory,pins,external_transfer_proof_pins,
  independent_custodian_rosters,external_transfer_observations});
 const historical=new Set();
 for(const entry of stored.entries){
  const ev=entry.evidence;
  for(const snapshotBytes of Object.values(ev.bundle.snapshots)){
   const snapshot=JSON.parse(snapshotBytes);
   for(const record of snapshot.entries){
    historical.add(record.evidence.witness.spki_sha256);
    for(const reviewer of record.evidence.genesis.reviewers)historical.add(reviewer.spki_sha256);
    for(const t of record.evidence.transitions)
     for(const reviewer of t.roster.reviewers)historical.add(reviewer.spki_sha256);
   }
  }
  for(const item of ev.bundle.entries)
   for(const signer of item.original.decision.independent_recovery_witnesses)
    historical.add(signer.spki_sha256);
  for(const custodian of ev.independent_custodians)historical.add(custodian.spki_sha256);
 }
 assert.ok(previous_checkpoint&&Object.getPrototypeOf(previous_checkpoint)===Object.prototype,
  'Previously signed checkpoint required');
 assert.ok(next_checkpoint&&Object.getPrototypeOf(next_checkpoint)===Object.prototype,
  'Proposed successor checkpoint required');
 assert.ok(isSha(external_previous_checkpoint_sha256)&&isSha(external_next_checkpoint_sha256),
  'Two independent checkpoint SHA-256 anchors required');
 const oldKeys=keysFor(previous_observers,external_previous_observer_pins,historical);
 const newKeys=keysFor(next_observers,external_next_observer_pins,historical);
 assert.deepEqual(previous_checkpoint,payloadFor(previous_checkpoint),'Malformed previous checkpoint payload');
 assert.deepEqual(next_checkpoint,payloadFor(next_checkpoint),'Malformed successor checkpoint payload');
 assert.deepEqual(previous_checkpoint.observer_pins,[...external_previous_observer_pins].sort(),
  'Previous checkpoint observer roster mismatch');
 assert.deepEqual(next_checkpoint.observer_pins,[...external_next_observer_pins].sort(),
  'Successor checkpoint observer roster mismatch');
 const oldDigest=sha(canonical({payload:previous_checkpoint,signatures:previous_signatures}));
 assert.equal(oldDigest,external_previous_checkpoint_sha256,'Previous checkpoint external digest mismatch');
 verifySignatures(previous_checkpoint,previous_signatures,oldKeys);
 assert.equal(next_checkpoint.checkpoint_sequence,previous_checkpoint.checkpoint_sequence+1,
  'Checkpoint sequence must increment exactly once');
 assert.equal(next_checkpoint.previous_checkpoint_sha256,oldDigest,'Checkpoint handoff predecessor mismatch');
 assert.equal(previous_checkpoint.floor_sequence,next_checkpoint.floor_sequence,
  'Signed checkpoint rollback floor sequence changed');
 assert.equal(previous_checkpoint.floor_sha256,next_checkpoint.floor_sha256,
  'Signed checkpoint historical rollback floor changed');
 assert.equal(next_checkpoint.head_sha256,stored.verified.head_sha256,'Successor checkpoint custody head mismatch');
 assert.equal(next_checkpoint.floor_sequence,stored.verified.floor_sequence,
  'Successor checkpoint rollback floor mismatch');
 assert.equal(next_checkpoint.floor_sha256,stored.verified.floor_sha256,
  'Successor checkpoint rollback floor digest mismatch');
 assert.equal(next_checkpoint.snapshot_sha256,stored.snapshot_sha256,
  'Successor checkpoint stored snapshot hash mismatch');
 const currentDigest=sha(canonical({payload:next_checkpoint,signatures:next_signatures}));
 assert.equal(currentDigest,external_next_checkpoint_sha256,'Successor external checkpoint digest mismatch');
 verifySignatures(next_checkpoint,next_signatures,newKeys);
 // Independently signed handoff: the old quorum must also co-sign the exact successor payload.
 verifySignatures(next_checkpoint,successor_approvals,oldKeys);
 assert.ok(Array.isArray(external_checkpoint_observations)&&external_checkpoint_observations.length<=128,
  'External checkpoint conflict observations required');
 for(const o of external_checkpoint_observations){
  assert.ok(Number.isSafeInteger(o?.checkpoint_sequence)&&o.checkpoint_sequence>=1,
   'Invalid externally observed checkpoint sequence');
  assert.ok(isSha(o.checkpoint_sha256),'Invalid observed checkpoint digest');
  if(o.checkpoint_sequence===next_checkpoint.checkpoint_sequence)
   assert.equal(o.checkpoint_sha256,currentDigest,'Conflicting independent successor checkpoint observation');
  if(o.checkpoint_sequence===previous_checkpoint.checkpoint_sequence)
   assert.equal(o.checkpoint_sha256,oldDigest,'Conflicting independent predecessor checkpoint observation');
 }
 return Object.freeze({schema:'palaco.citadel.atelier.verified-checkpoint-handoff/1',
  previous_checkpoint_sha256:oldDigest,checkpoint_sha256:currentDigest,
  checkpoint_sequence:next_checkpoint.checkpoint_sequence,
  custody_head_sha256:stored.verified.head_sha256,
  snapshot_sha256:stored.snapshot_sha256,
  predecessor_signatures_verified:2,successor_signatures_verified:2,
  handoff_approvals_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
// Expose pure signature gates for v7.121 offline evidence verification.
module.exports={DOMAIN,payloadFor,keysFor,verifySignatures,verifyCheckpointHandoff};
