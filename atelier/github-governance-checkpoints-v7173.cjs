'use strict';
// Review-only suffix of fully verified v7.172 history. No trust provisioning.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const {rosterDigest,transitionPayload,runtimePayload}=require('./github-runtime-roster-v7171.cjs');
const {verifyRecoveryHistory,governanceDigest,emergencyPayload}=require('./github-emergency-witness-v7172.cjs');
const {validateEvidence}=require('./github-runtime-witness-v7170.cjs');
const DOMAIN='PALACO-CITADEL-GOVERNANCE-CHECKPOINT-V7173\0',MAX_ENTRIES=32;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const digest=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(x,keys){assert.ok(x&&Object.getPrototypeOf(x)===Object.prototype,'Plain record required');assert.deepEqual(Object.keys(x).sort(),[...keys].sort(),'Unexpected fields');}
const active=r=>r.members.filter(m=>!m.revoked);
const fixed=r=>active(r).map(({id,spki_sha256,public_key_pem})=>({id,spki_sha256,public_key_pem}));
function pair(members){
 assert.ok(Array.isArray(members)&&members.length===2,'Two fixed checkpoint identities required');
 const g=members.map(m=>{exact(m,['id','spki_sha256','public_key_pem']);return {...m,revoked:false};});
 const r={revision:1,members:g};rosterDigest(r);return r;
}
function separate(...rosters){
 const ids=new Set(),pins=new Set();
 for(const r of rosters){rosterDigest(r);for(const m of r.members){
  assert.ok(!ids.has(m.id)&&!pins.has(m.spki_sha256),'Historical role overlap');ids.add(m.id);pins.add(m.spki_sha256);
 }}
}
function startState(base,checkpoints){
 const old=verifyRecoveryHistory(base),governance=pair(base.governance),checkpoint=pair(checkpoints);
 separate(old.roster,governance,checkpoint);
 return {runtime:old.roster,governance,checkpoint,base_head_sha256:old.head_sha256,position:0,
  head_sha256:digest('genesis',{base_head_sha256:old.head_sha256,governance_sha256:rosterDigest(governance),checkpoint_sha256:rosterDigest(checkpoint)})};
}
function eventPayload(state,{kind,next,incident}){
 assert.ok(state.position<MAX_ENTRIES,'History budget');
 let transition,rt=state.runtime,gov=state.governance;
 if(kind==='GOVERNANCE'){
  assert.equal(incident,undefined,'Unexpected incident');transition=transitionPayload(gov,next);gov=transition.roster;
 }else if(kind==='RUNTIME_REGULAR'){
  assert.equal(incident,undefined,'Unexpected incident');transition=transitionPayload(rt,next);rt=transition.roster;
 }else{
  assert.equal(kind,'RUNTIME_EMERGENCY','Unknown transition kind');
  transition=emergencyPayload({previous:rt,next,previous_history_sha256:state.head_sha256,incident,governance:fixed(gov)});rt=transition.roster;
 }
 separate(rt,gov,state.checkpoint);
 return {schema:'palaco.citadel.governance-checkpoint-event/1',kind,position:state.position+1,previous_sha256:state.head_sha256,
  runtime_sha256:rosterDigest(state.runtime),governance_sha256:rosterDigest(state.governance),
  checkpoint_sha256:rosterDigest(state.checkpoint),transition,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(role,p){
 assert.ok(['governance-predecessor','governance-successor','runtime-predecessor','runtime-successor','emergency-governance','checkpoint','runtime-attestation'].includes(role),'Unknown role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function verifyPair(r,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2,'Two signatures required');
 const members=active(r);
 for(let i=0;i<2;i++){
  const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature encoding');
  const bytes=Buffer.from(s.signature,'base64url');assert.equal(bytes.length,64);assert.equal(bytes.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),bytes),'Signature rejected');
 }
}
function checkpointPayload(event){
 return {schema:'palaco.citadel.constitutional-recovery-checkpoint/1',position:event.payload.position,previous_sha256:event.payload.previous_sha256,
  event_sha256:digest('event',event),scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function advance(state,entry){
 exact(entry,['event','checkpoint_payload','checkpoint_signatures']);const ev=entry.event;
 exact(ev,['payload','authorizer_signatures','successor_signatures']);
 const p=eventPayload(state,{kind:ev.payload.kind,next:ev.payload.transition.roster,incident:ev.payload.transition.incident});
 assert.deepEqual(ev.payload,p,'Event payload mismatch');
 const successor=p.transition.roster;
 if(p.kind==='GOVERNANCE'){
  verifyPair(state.governance,'governance-predecessor',p,ev.authorizer_signatures);
  verifyPair(successor,'governance-successor',p,ev.successor_signatures);
 }else{
  verifyPair(p.kind==='RUNTIME_EMERGENCY'?state.governance:state.runtime,p.kind==='RUNTIME_EMERGENCY'?'emergency-governance':'runtime-predecessor',p,ev.authorizer_signatures);
  verifyPair(successor,'runtime-successor',p,ev.successor_signatures);
 }
 const cp=checkpointPayload(ev);assert.deepEqual(entry.checkpoint_payload,cp,'Checkpoint payload mismatch');
 verifyPair(state.checkpoint,'checkpoint',cp,entry.checkpoint_signatures);
 return {...state,runtime:p.kind==='GOVERNANCE'?state.runtime:successor,governance:p.kind==='GOVERNANCE'?successor:state.governance,
  position:p.position,head_sha256:digest('entry',{previous:state.head_sha256,entry})};
}
function verifyHistory({base,checkpoints,entries,pins,externalIncidents,externalObservations}){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256','checkpoint_sha256']);
 for(const k of ['genesis_sha256','head_sha256','floor_sha256','checkpoint_sha256'])assert.ok(hex(pins[k]),'External anchor required');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0,'Invalid rollback floor');
 assert.ok(Array.isArray(entries)&&entries.length<=MAX_ENTRIES,'History budget');
 assert.ok(Array.isArray(externalIncidents)&&externalIncidents.length<=MAX_ENTRIES,'Incident budget');
 assert.ok(Array.isArray(externalObservations)&&externalObservations.length<=2*(MAX_ENTRIES+1),'Observation budget');
 let state=startState(base,checkpoints);
 assert.equal(state.head_sha256,pins.genesis_sha256,'Genesis pin mismatch');
 assert.equal(rosterDigest(state.checkpoint),pins.checkpoint_sha256,'Checkpoint pin mismatch');
 const positions=new Map([[0,state.head_sha256]]),incidents=new Map(),spent=new Set(base.externalIncidents.map(i=>i.id));
 const newSpent=new Set();let governanceTransitions=0,emergencyTransitions=0;
 for(const i of externalIncidents){exact(i,['id','evidence_sha256']);assert.ok(typeof i.id==='string'&&/^[A-Za-z0-9_-]{3,100}$/.test(i.id)&&hex(i.evidence_sha256)&&!incidents.has(i.id)&&!spent.has(i.id),'Invalid, duplicate or previously used incident anchor');incidents.set(i.id,i.evidence_sha256);}
 for(const entry of entries){
  const next=advance(state,entry),p=entry.event.payload;
  if(p.kind==='RUNTIME_EMERGENCY'){
   const i=p.transition.incident;assert.ok(!newSpent.has(i.id)&&incidents.get(i.id)===i.evidence_sha256,'Incident anchor missing, mismatched or reused');newSpent.add(i.id);emergencyTransitions++;
  }
  if(p.kind==='GOVERNANCE')governanceTransitions++;
  state=next;positions.set(state.position,state.head_sha256);
 }
 assert.equal(newSpent.size,incidents.size,'Unused incident anchors');
 assert.equal(state.head_sha256,pins.head_sha256,'History head mismatch');
 assert.equal(positions.get(pins.floor_position),pins.floor_sha256,'Rollback floor mismatch');
 for(const o of externalObservations){
  exact(o,['position','head_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=0&&hex(o.head_sha256),'Invalid observation');
  assert.equal(positions.get(o.position),o.head_sha256,'Conflicting or future checkpoint observation');
 }
 return {...state,governance_transitions:governanceTransitions,emergency_transitions:emergencyTransitions,checkpoint_signatures_verified:entries.length*2,
  actual_independent_organizations_verified:false,incident_truth_verified:false,authorization:'DENY',release_approved:false};
}
function attestationPayload(e,state){
 return {schema:'palaco.citadel.checkpoint-bound-runtime-attestation/1',history_head_sha256:state.head_sha256,position:state.position,
  governance_sha256:rosterDigest(state.governance),checkpoint_sha256:rosterDigest(state.checkpoint),runtime:runtimePayload(e,state.runtime),
  scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyAttestation(e,{history,expectedChallenge,manifest,expectedRuntime,directory,externalEvidenceSha,payload,signatures}){
 const s=verifyHistory(history),count=validateEvidence(e,{expectedChallenge,manifest,expectedRuntime,directory});
 assert.ok(hex(externalEvidenceSha)&&externalEvidenceSha===e.evidence_sha256,'External evidence pin mismatch');
 const p=attestationPayload(e,s);assert.deepEqual(payload,p,'Checkpoint attestation binding mismatch');
 verifyPair(s.runtime,'runtime-attestation',p,signatures);
 return Object.freeze({schema:'palaco.citadel.verified-checkpoint-runtime-attestation/1',history_head_sha256:s.head_sha256,position:s.position,
  evidence_sha256:e.evidence_sha256,loaded_dependency_count:count,witness_signatures_verified:2,checkpoint_signatures_verified:s.checkpoint_signatures_verified,
  runtime_execution_truth_verified:false,independent_organizations_verified:false,authorization:'DENY',release_approved:false});
}
module.exports={DOMAIN,MAX_ENTRIES,startState,eventPayload,messageFor,checkpointPayload,advance,verifyHistory,attestationPayload,verifyAttestation};
