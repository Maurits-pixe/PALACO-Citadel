'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {DOMAIN:ROSTER}=require('./github-witness-trust-roster.cjs');
const {DOMAIN,verifyTransition}=require('./github-witness-root-transition.cjs');
const pairs=Array.from({length:4},()=>crypto.generateKeyPairSync('ed25519'));
const pin=(i,id)=>({signerId:id,status:'ACTIVE',
 publicKeyPem:pairs[i].publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(pairs[i].publicKey.export({type:'spki',format:'der'}))});
const old=pin(0,'old-root'),next=pin(1,'new-root');
const witness={...pin(2,'witness-2'),witnessId:'witness-2'};
const entries=[{witness_id:witness.witnessId,spki_sha256:witness.spkiSha256,
 public_key_pem:witness.publicKeyPem,operator_domain:'independent-witness',status:'ACTIVE'},
 {witness_id:'witness-3',spki_sha256:pin(3,'witness-3').spkiSha256,
 public_key_pem:pin(3,'witness-3').publicKeyPem,
 operator_domain:'separate-witness',status:'REVOKED'}];
const sign=(payload,privateKey,domain)=>crypto.sign(null,
 Buffer.concat([Buffer.from(domain),canonical(payload)]),privateKey).toString('base64url');
function roster(i,change={}){
 const p={schema:'palaco.citadel.atelier.witness-trust-roster/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence:1,previous_sha256:null,
 root_signer_id:i===0?old.signerId:next.signerId,
 archive_operator_domain:'archive-owner',entries,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,...change};
 return canonical({payload:p,signature:sign(p,pairs[i].privateKey,ROSTER)});
}
const previous=roster(0),successor=roster(1);
const id='d'.repeat(64),now=Date.parse('2026-11-29T09:00:00Z');
function proof(patch={},changes={}){
 const p={schema:'palaco.citadel.atelier.witness-root-transition/1',transition_id:id,
 previous_roster_sequence:1,previous_roster_sha256:sha(previous),
 successor_roster_sequence:1,successor_roster_sha256:sha(successor),
 previous_root_spki_sha256:old.spkiSha256,successor_root_spki_sha256:next.spkiSha256,
 independent_witness_id:witness.witnessId,archive_operator_domain:'archive-owner',
 issued_at:'2026-11-29T08:00:00Z',expires_at:'2026-11-29T10:00:00Z',
 action:'ACKNOWLEDGE_ROOT_TRANSITION_FOR_MANUAL_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,...patch};
 return canonical({payload:p,
 previous_signature:sign(p,pairs[0].privateKey,DOMAIN+'PREVIOUS_ROOT\n'),
 successor_signature:sign(p,pairs[1].privateKey,DOMAIN+'SUCCESSOR_ROOT\n'),
 witness_signature:sign(p,pairs[2].privateKey,DOMAIN+'WITNESS\n'),...changes});
}
const floorOld={sequence:1,head:sha(previous)},floorNew={sequence:1,head:sha(successor)};
function check(bytes=proof(),prev=[previous],succ=[successor],a=old,b=next,w=witness,
 oldFloor=floorOld,newFloor=floorNew,spent=[]){
 return verifyTransition(prev,succ,a,b,oldFloor,newFloor,w,bytes,now,spent);
}
test('triple-signed root transition preserves revoked witnesses and retains HOLD',()=>{
 const r=check();assert.equal(r.result,'THREE_SIGNATURE_ROOT_SUCCESSION_REVIEW_ONLY');
 assert.equal(r.historic_revocation_continuity_checked,true);
 assert.equal(r.transition_authorized,false);assert.equal(r.release_approved,false);
});
test('old and new roster pinning rejects rollback and forged successor head',()=>{
 assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/mismatched head/);
 assert.throws(()=>check(proof({successor_roster_sha256:'f'.repeat(64)})),/lineage/);
});
test('revocation cannot be resurrected or witness keys replaced during succession',()=>{
 const changed=entries.map(x=>({...x}));
 changed[1].status='ACTIVE';
 const newRoster=roster(1,{entries:changed});
 assert.throws(()=>check(undefined,undefined,[newRoster],old,next,witness,
 floorOld,{sequence:1,head:sha(newRoster)}),/membership/);
 const witnessSwap={...witness,spkiSha256:'f'.repeat(64)};
 assert.throws(()=>check(undefined,undefined,undefined,old,next,witnessSwap),/witness|keys/);
});
test('transition replay, stale time and forged authority refused',()=>{
 assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,undefined,
 undefined,undefined,[id]),/replay/);
 assert.throws(()=>check(proof({expires_at:'2026-11-29T08:30:00Z'})),/validity/);
 assert.throws(()=>check(proof({release_approved:true})),/authority/);
});
test('old, successor and witness signatures each independently verified',()=>{
 for(const field of ['previous_signature','successor_signature','witness_signature']){
  const forged=JSON.parse(proof());forged[field]='A'.repeat(86);
  assert.throws(()=>check(canonical(forged)),/signature/);
 }
});
test('same key, invalid role and noncanonical transition cannot become trusted',()=>{
 assert.throws(()=>check(undefined,undefined,undefined,old,old),/rotation|pin|root|forged authority/);
 const bad={...witness,witnessId:'archive-owner'};
 assert.throws(()=>check(undefined,undefined,undefined,old,next,bad),/witness/);
 assert.throws(()=>check(Buffer.concat([proof(),Buffer.from(' ')])),/Noncanonical/);
});
