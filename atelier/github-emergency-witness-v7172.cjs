'use strict';
// Review-only emergency succession: separate fixed governance keys, no authority grant.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const {rosterDigest,transitionPayload,messageFor,runtimePayload,MAX_TRANSITIONS}=require('./github-runtime-roster-v7171.cjs');
const {validateEvidence}=require('./github-runtime-witness-v7170.cjs');
const DOMAIN='PALACO-CITADEL-EMERGENCY-WITNESS-V7172\0';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const digest=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(x,keys){assert.ok(x&&Object.getPrototypeOf(x)===Object.prototype,'Plain record required');assert.deepEqual(Object.keys(x).sort(),[...keys].sort(),'Unexpected record fields');}
function normalizedGovernance(members){
 assert.ok(Array.isArray(members)&&members.length===2,'Two governance members required');
 let last='';const pins=new Set();
 return members.map(m=>{
  exact(m,['id','spki_sha256','public_key_pem']);
  assert.ok(typeof m.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(m.id)&&m.id>last,'Governance identity order');last=m.id;
  assert.ok(hex(m.spki_sha256)&&!pins.has(m.spki_sha256),'Distinct governance keys required');pins.add(m.spki_sha256);
  assert.ok(typeof m.public_key_pem==='string'&&m.public_key_pem.length<=4096,'Governance public key');
  const key=crypto.createPublicKey(m.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519');assert.equal(sha(key.export({format:'der',type:'spki'})),m.spki_sha256,'Governance SPKI mismatch');
  assert.equal(key.export({format:'pem',type:'spki'}),m.public_key_pem,'Noncanonical governance key');
  return {id:m.id,spki_sha256:m.spki_sha256,public_key_pem:m.public_key_pem};
 });
}
function governanceDigest(g){return digest('governance',normalizedGovernance(g));}
function separate(roster,g){
 rosterDigest(roster);
 for(const m of roster.members)for(const k of g)assert.ok(m.id!==k.id&&m.spki_sha256!==k.spki_sha256,'Governance and historical witness roles overlap');
}
function genesisDigest(genesis,g){
 assert.equal(genesis.revision,1,'Genesis revision');assert.ok(genesis.members.every(m=>!m.revoked),'Genesis revocation not allowed');
 return digest('genesis',{roster_sha256:rosterDigest(genesis),governance_sha256:governanceDigest(g)});
}
function emergencyPayload({previous,next,previous_history_sha256,incident,governance}){
 const normal=transitionPayload(previous,next);
 assert.ok(hex(previous_history_sha256),'Missing history predecessor');
 exact(incident,['id','evidence_sha256','reason','affected_ids']);
 assert.ok(typeof incident.id==='string'&&/^[A-Za-z0-9_-]{3,100}$/.test(incident.id)&&hex(incident.evidence_sha256),'Incident anchor required');
 assert.ok(['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid emergency reason');
 const affected=previous.members.filter(m=>!m.revoked&&normal.roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
 assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires newly revoked witnesses');
 assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
 const oldIds=new Set(previous.members.map(m=>m.id));
 assert.ok(normal.roster.members.filter(m=>!oldIds.has(m.id)).every(m=>!m.revoked),'New witness cannot enter already revoked');
 const g=normalizedGovernance(governance);separate(previous,g);separate(normal.roster,g);
 return {schema:'palaco.citadel.emergency-witness-transition/1',previous_history_sha256,
  previous_roster_sha256:normal.previous_sha256,revision:normal.revision,roster:normal.roster,
  governance_sha256:governanceDigest(g),incident:{id:incident.id,evidence_sha256:incident.evidence_sha256,reason:incident.reason,affected_ids:[...affected]},
  scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function emergencyMessage(role,payload){assert.ok(['governance','successor','runtime'].includes(role),'Invalid recovery signature role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(payload));}
function verifySignatures(members,message,signatures){
 assert.ok(Array.isArray(signatures)&&signatures.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){
  const m=members[i],s=signatures[i];exact(s,['id','spki_sha256','signature']);
  assert.equal(s.id,m.id,'Wrong or revoked witness identity');assert.equal(s.spki_sha256,m.spki_sha256,'Signature key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature encoding');
  const sig=Buffer.from(s.signature,'base64url');assert.equal(sig.length,64);assert.equal(sig.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,message,crypto.createPublicKey(m.public_key_pem),sig),'Signature rejected');
 }
}
const active=r=>r.members.filter(m=>!m.revoked);
function entryDigest(previous,entry){assert.ok(hex(previous),'Invalid history predecessor');return digest('entry',{previous,entry});}
function verifyRecoveryHistory({genesis,governance,entries,pins,externalIncidents}){
 exact(pins,['genesis_sha256','head_sha256','floor_revision','floor_sha256','governance_sha256']);
 for(const k of ['genesis_sha256','head_sha256','floor_sha256','governance_sha256'])assert.ok(hex(pins[k]),'Missing external anchor');
 assert.ok(Number.isSafeInteger(pins.floor_revision)&&pins.floor_revision>=1,'Invalid rollback floor');
 assert.ok(Array.isArray(entries)&&entries.length<=MAX_TRANSITIONS,'History budget');
 assert.ok(Array.isArray(externalIncidents)&&externalIncidents.length<=MAX_TRANSITIONS,'Incident budget');
 const incidents=new Map();
 for(const i of externalIncidents){exact(i,['id','evidence_sha256']);assert.ok(typeof i.id==='string'&&/^[A-Za-z0-9_-]{3,100}$/.test(i.id)&&hex(i.evidence_sha256)&&!incidents.has(i.id),'Duplicate or invalid incident anchor');incidents.set(i.id,i.evidence_sha256);}
 const g=normalizedGovernance(governance);assert.equal(governanceDigest(g),pins.governance_sha256,'Governance anchor mismatch');
 separate(genesis,g);
 let current=genesis,head=genesisDigest(genesis,g),recovered=0;
 assert.equal(head,pins.genesis_sha256,'Genesis anchor mismatch');
 const floors=new Map([[1,head]]),spent=new Set();
 for(const entry of entries){
  exact(entry,['kind','transition']);
  const t=entry.transition;
  if(entry.kind==='REGULAR'){
   exact(t,['payload','predecessor_signatures','successor_signatures']);
   const p=transitionPayload(current,t.payload.roster);assert.deepEqual(t.payload,p,'Regular payload mismatch');separate(p.roster,g);
   verifySignatures(active(current),messageFor('predecessor',p),t.predecessor_signatures);
   verifySignatures(active(p.roster),messageFor('successor',p),t.successor_signatures);
   current=p.roster;
  }else{
   assert.equal(entry.kind,'EMERGENCY','Unknown transition kind');exact(t,['payload','governance_signatures','successor_signatures']);
   const p=emergencyPayload({previous:current,next:t.payload.roster,previous_history_sha256:head,incident:t.payload.incident,governance:g});
   assert.deepEqual(t.payload,p,'Emergency payload mismatch');
   assert.ok(!spent.has(p.incident.id)&&incidents.get(p.incident.id)===p.incident.evidence_sha256,'Incident anchor missing, mismatched or reused');
   verifySignatures(g,emergencyMessage('governance',p),t.governance_signatures);
   verifySignatures(active(p.roster),emergencyMessage('successor',p),t.successor_signatures);
   spent.add(p.incident.id);recovered++;current=p.roster;
  }
  head=entryDigest(head,entry);floors.set(current.revision,head);
 }
 assert.equal(spent.size,incidents.size,'Unused incident anchors');
 assert.equal(head,pins.head_sha256,'History head mismatch');
 assert.equal(floors.get(pins.floor_revision),pins.floor_sha256,'Rollback floor mismatch');
 return {roster:current,head_sha256:head,roster_sha256:rosterDigest(current),governance_sha256:pins.governance_sha256,
  revision:current.revision,verified_transitions:entries.length,emergency_transitions:recovered,authorization:'DENY',release_approved:false};
}
function recoveredRuntimePayload(e,verified){
 return {schema:'palaco.citadel.recovery-history-runtime-attestation/1',history_head_sha256:verified.head_sha256,
  governance_sha256:verified.governance_sha256,runtime:runtimePayload(e,verified.roster),scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyRecoveredRuntime(e,{history,expectedChallenge,manifest,expectedRuntime,directory,externalEvidenceSha,payload,signatures}){
 const v=verifyRecoveryHistory(history),count=validateEvidence(e,{expectedChallenge,manifest,expectedRuntime,directory});
 assert.ok(hex(externalEvidenceSha)&&externalEvidenceSha===e.evidence_sha256,'External evidence pin mismatch');
 const p=recoveredRuntimePayload(e,v);assert.deepEqual(payload,p,'Recovered runtime payload mismatch');
 verifySignatures(active(v.roster),emergencyMessage('runtime',p),signatures);
 return Object.freeze({schema:'palaco.citadel.verified-recovered-runtime/1',history_head_sha256:v.head_sha256,roster_sha256:v.roster_sha256,
  revision:v.revision,emergency_transitions:v.emergency_transitions,loaded_dependency_count:count,witness_signatures_verified:2,
  incident_truth_verified:false,independent_organizations_verified:false,runtime_execution_truth_verified:false,authorization:'DENY',release_approved:false});
}
module.exports={DOMAIN,governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest,verifyRecoveryHistory,recoveredRuntimePayload,verifyRecoveredRuntime};
