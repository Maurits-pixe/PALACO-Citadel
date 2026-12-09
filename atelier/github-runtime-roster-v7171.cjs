'use strict';
// Dedicated runtime-witness role. No operational authority or external provisioning.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const {validateEvidence}=require('./github-runtime-witness-v7170.cjs');
const DOMAIN='PALACO-CITADEL-RUNTIME-WITNESS-ROSTER-V7171\0';
const MAX_MEMBERS=64,MAX_TRANSITIONS=32;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const digest=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(x,keys){assert.ok(x&&Object.getPrototypeOf(x)===Object.prototype,'Plain record required');assert.deepEqual(Object.keys(x).sort(),[...keys].sort(),'Unexpected record fields');}
function normalizedRoster(r){
 exact(r,['revision','members']);
 assert.ok(Number.isSafeInteger(r.revision)&&r.revision>=1&&r.revision<=MAX_TRANSITIONS+1,'Invalid roster revision');
 assert.ok(Array.isArray(r.members)&&r.members.length>=2&&r.members.length<=MAX_MEMBERS,'Roster size');
 const keys=new Set();let last='';
 const members=r.members.map(m=>{
  exact(m,['id','spki_sha256','public_key_pem','revoked']);
  assert.ok(typeof m.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(m.id)&&m.id>last,'Unordered or duplicate identity');last=m.id;
  assert.ok(typeof m.revoked==='boolean'&&hex(m.spki_sha256)&&!keys.has(m.spki_sha256),'Invalid or duplicate key');
  assert.ok(typeof m.public_key_pem==='string'&&m.public_key_pem.length<=4096,'Invalid public key');
  const key=crypto.createPublicKey(m.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519');assert.equal(sha(key.export({format:'der',type:'spki'})),m.spki_sha256,'SPKI mismatch');
  assert.equal(key.export({format:'pem',type:'spki'}),m.public_key_pem,'Noncanonical public key');
  keys.add(m.spki_sha256);
  return {id:m.id,spki_sha256:m.spki_sha256,public_key_pem:m.public_key_pem,revoked:m.revoked};
 });
 assert.equal(members.filter(m=>!m.revoked).length,2,'Exactly two active runtime witnesses required');
 return {revision:r.revision,members};
}
function rosterDigest(r){return digest('roster',normalizedRoster(r));}
function transitionPayload(previous,next){
 const a=normalizedRoster(previous),b=normalizedRoster(next);
 assert.equal(b.revision,a.revision+1,'Roster revision gap');
 const nextById=new Map(b.members.map(m=>[m.id,m]));
 for(const old of a.members){
  const n=nextById.get(old.id);assert.ok(n,'Historical witness removed');
  assert.equal(n.spki_sha256,old.spki_sha256,'Identity key substitution');
  assert.equal(n.public_key_pem,old.public_key_pem,'Identity key encoding substitution');
  assert.ok(!old.revoked||n.revoked,'Permanent revocation violation');
 }
 assert.notDeepEqual(a.members,b.members,'Empty roster transition');
 return {schema:'palaco.citadel.runtime-witness-roster-transition/1',previous_sha256:rosterDigest(a),revision:b.revision,roster:b,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(role,payload){assert.ok(['predecessor','successor','runtime'].includes(role),'Invalid signature role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(payload));}
function verifySignatures(roster,role,payload,signatures){
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Two signatures required');
 const active=normalizedRoster(roster).members.filter(m=>!m.revoked);
 for(let i=0;i<2;i++){
  const s=signatures[i],m=active[i];exact(s,['id','spki_sha256','signature']);
  assert.equal(s.id,m.id,'Wrong or revoked witness identity');assert.equal(s.spki_sha256,m.spki_sha256,'Witness key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature encoding');
  const sig=Buffer.from(s.signature,'base64url');assert.equal(sig.length,64);assert.equal(sig.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(role,payload),crypto.createPublicKey(m.public_key_pem),sig),'Witness signature rejected');
 }
}
function verifyHistory({genesis,transitions,pins}){
 exact(pins,['genesis_sha256','head_sha256','floor_revision','floor_sha256']);
 for(const k of ['genesis_sha256','head_sha256','floor_sha256'])assert.ok(hex(pins[k]),'Missing external anchor');
 assert.ok(Number.isSafeInteger(pins.floor_revision)&&pins.floor_revision>=1,'Invalid rollback floor');
 assert.ok(Array.isArray(transitions)&&transitions.length<=MAX_TRANSITIONS,'Transition budget');
 let current=normalizedRoster(genesis);assert.equal(current.revision,1,'Genesis revision');assert.ok(current.members.every(m=>!m.revoked),'Genesis revocation not allowed');
 let head=rosterDigest(current);assert.equal(head,pins.genesis_sha256,'Genesis pin mismatch');
 const history=new Map([[1,head]]);
 for(const t of transitions){
  exact(t,['payload','predecessor_signatures','successor_signatures']);
  const p=transitionPayload(current,t.payload.roster);
  assert.deepEqual(t.payload,p,'Transition payload mismatch');
  verifySignatures(current,'predecessor',p,t.predecessor_signatures);
  verifySignatures(p.roster,'successor',p,t.successor_signatures);
  current=p.roster;head=rosterDigest(current);history.set(current.revision,head);
 }
 assert.equal(head,pins.head_sha256,'Roster head mismatch');
 assert.equal(history.get(pins.floor_revision),pins.floor_sha256,'Rollback floor mismatch');
 return {roster:current,head_sha256:head,revision:current.revision,verified_transitions:transitions.length,authorization:'DENY',release_approved:false};
}
function runtimePayload(e,roster){
 const r=normalizedRoster(roster);
 return {schema:'palaco.citadel.roster-bound-runtime-attestation/1',roster_revision:r.revision,roster_sha256:rosterDigest(r),
  evidence_sha256:e.evidence_sha256,runtime_binary_sha256:e.runtime.binary_sha256,
  receipt_sha256:e.dependency_evidence.receipt.receipt_sha256,
  active_witnesses:r.members.filter(m=>!m.revoked).map(({id,spki_sha256})=>({id,spki_sha256})),
  scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyRuntimeAttestation(e,{history,expectedChallenge,manifest,expectedRuntime,directory,externalEvidenceSha,payload,signatures}){
 const verified=verifyHistory(history);
 const count=validateEvidence(e,{expectedChallenge,manifest,expectedRuntime,directory});
 assert.ok(hex(externalEvidenceSha)&&externalEvidenceSha===e.evidence_sha256,'External evidence pin mismatch');
 const expected=runtimePayload(e,verified.roster);
 assert.deepEqual(payload,expected,'Runtime attestation roster binding mismatch');
 verifySignatures(verified.roster,'runtime',expected,signatures);
 return Object.freeze({schema:'palaco.citadel.verified-roster-bound-runtime-attestation/1',roster_revision:verified.revision,
  roster_sha256:verified.head_sha256,evidence_sha256:e.evidence_sha256,witness_signatures_verified:2,loaded_dependency_count:count,
  historical_transitions_verified:verified.verified_transitions,external_roster_floor_matched:true,
  current_external_revocation_freshness_verified:false,independent_organizations_verified:false,runtime_execution_truth_verified:false,
  authorization:'DENY',release_approved:false});
}
module.exports={DOMAIN,MAX_MEMBERS,MAX_TRANSITIONS,rosterDigest,transitionPayload,messageFor,verifyHistory,runtimePayload,verifyRuntimeAttestation};
