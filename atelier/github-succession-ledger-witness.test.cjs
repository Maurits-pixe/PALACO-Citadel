'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {DOMAIN:ROSTER}=require('./github-witness-trust-roster.cjs');
const {DOMAIN,verifyTransition}=require('./github-witness-root-transition.cjs');
const {verifyLedger,entryFor,entryHash}=require('./github-root-succession-ledger.cjs');
const {verifyWitness,DOMAIN:WITNESS_DOMAIN}=require('./github-succession-ledger-witness.cjs');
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
function checkTransition(bytes=proof(),prev=[previous],succ=[successor],a=old,b=next,w=witness,
 oldFloor=floorOld,newFloor=floorNew,spent=[]){
 return verifyTransition(prev,succ,a,b,oldFloor,newFloor,w,bytes,now,spent);
}

const previousContext={previousBytes:[previous],successorBytes:[successor],
 previousTrust:old,successorTrust:next,previousFloor:floorOld,successorFloor:floorNew,
 witnessTrust:witness,transitionBytes:proof()};
const v=verifyTransition(previousContext.previousBytes,previousContext.successorBytes,
 old,next,floorOld,floorNew,witness,previousContext.transitionBytes,now,[]);
const first=entryFor(v,previousContext.transitionBytes,1,null);
const ledger=entries=>canonical({schema:'palaco.citadel.atelier.root-succession-ledger/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const floor={sequence:1,head:first.entry_sha256};
const check=(entries=[first],contexts=[previousContext],f=floor)=>
 verifyLedger(ledger(entries),contexts,f,now);

const witnessKey=crypto.generateKeyPairSync('ed25519');
const witnessTrust={witnessId:'succession-observer',
 publicKeyPem:witnessKey.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(witnessKey.publicKey.export({type:'spki',format:'der'})),
 operatorDomain:'independent-observer',archiveOperatorDomain:'archive-owner',
 status:'ACTIVE'};
const observationId='f'.repeat(64);
function observation(patch={}){
 const p={schema:'palaco.citadel.atelier.succession-ledger-witness/1',
 witness_id:witnessTrust.witnessId,observation_id:observationId,
 ledger_sha256:sha(ledger([first])),ledger_sequence:1,
 ledger_head_sha256:first.entry_sha256,
 first_root_spki_sha256:old.spkiSha256,
 latest_root_spki_sha256:next.spkiSha256,
 observed_at:'2026-11-29T08:30:00Z',
 action:'ACKNOWLEDGE_PINNED_SUCCESSION_LEDGER_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(WITNESS_DOMAIN),canonical(p)]),
 witnessKey.privateKey).toString('base64url')});
}
const verify=(raw=observation(),trust=witnessTrust,pin=floor,bytes=ledger([first]),spent=[])=>
 verifyWitness(bytes,[previousContext],pin,now,raw,trust,spent);
test('separately signed ledger witness retains HOLD and no root activation',()=>{
 const r=verify();assert.equal(r.result,'PINNED_SUCCESSION_LEDGER_WITNESS_VALID_FOR_REVIEW_ONLY');
 assert.equal(r.ledger_head_sha256,first.entry_sha256);
 assert.equal(r.actual_independence_proven,false);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);
});
test('split-view or altered complete ledger bytes rejected even with valid witness signature',()=>{
 assert.throws(()=>verify(observation({ledger_head_sha256:'a'.repeat(64)})),/Conflicting/);
 assert.throws(()=>verify(observation({ledger_sha256:'a'.repeat(64)})),/Conflicting/);
 assert.throws(()=>verify(undefined,undefined,undefined,Buffer.concat([ledger([first]),Buffer.from(' ')])),/Malformed/);
});
test('independent minimum pin resists rollback and competing ledger history',()=>{
 assert.throws(()=>verify(undefined,undefined,{sequence:1,head:'a'.repeat(64)}),/external pin/);
 assert.throws(()=>verify(undefined,undefined,{sequence:2,head:first.entry_sha256}),/rollback/);
});
test('revoked and mixed-role witness or changed SPKI pin rejected',()=>{
 assert.throws(()=>verify(undefined,{...witnessTrust,status:'REVOKED'}),/Missing active/);
 assert.throws(()=>verify(undefined,{...witnessTrust,operatorDomain:'archive-owner'}),/non-archive/);
 assert.throws(()=>verify(undefined,{...witnessTrust,spkiSha256:'a'.repeat(64)}),/Untrusted/);
});
test('replayed observation, future/stale observation and forged release rejected',()=>{
 assert.throws(()=>verify(undefined,undefined,undefined,undefined,[observationId]),/replay/);
 assert.throws(()=>verify(observation({observed_at:'2026-11-27T07:00:00Z'})),/Stale/);
 assert.throws(()=>verify(observation({observed_at:'2026-11-29T10:00:00Z'})),/future/);
 assert.throws(()=>verify(observation({release_approved:true})),/forged/);
});
test('forged Ed25519 signature and noncanonical envelope refused',()=>{
 const tampered=JSON.parse(observation());tampered.payload.observed_at='2026-11-29T08:31:00Z';
 assert.throws(()=>verify(canonical(tampered)),/signature/);
 assert.throws(()=>verify(Buffer.concat([observation(),Buffer.from(' ')])),/Noncanonical/);
});
