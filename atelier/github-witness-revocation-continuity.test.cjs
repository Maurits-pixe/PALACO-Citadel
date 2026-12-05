'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {DOMAIN:ROSTER}=require('./github-witness-trust-roster.cjs');
const {DOMAIN,verifyTransition}=require('./github-witness-root-transition.cjs');
const {verifyLedger,entryFor,entryHash}=require('./github-root-succession-ledger.cjs');
const {verifyWitness,DOMAIN:WITNESS_DOMAIN}=require('./github-succession-ledger-witness.cjs');
const {entryFor:continuityEntry,entryHash:continuityHash,verifyContinuity}=require('./github-succession-witness-continuity.cjs');
const {verifyRevocationContinuity}=require('./github-witness-revocation-continuity.cjs');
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

const secondId='a'.repeat(64);
const secondObservation=observation({observation_id:secondId,observed_at:'2026-11-29T08:40:00Z'});
const firstWitness=observation();
const validated=verifyWitness(ledger([first]),[previousContext],floor,now,firstWitness,witnessTrust,[]);
const validatedSecond=verifyWitness(ledger([first]),[previousContext],floor,now,secondObservation,witnessTrust,[]);
const entryA=continuityEntry(validated,firstWitness,witnessTrust,1,null);
const entryB=continuityEntry(validatedSecond,secondObservation,witnessTrust,2,entryA.entry_sha256);
const continuities=(entries)=>canonical({schema:'palaco.citadel.atelier.succession-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,decision:'HOLD',publication:'DENY',release_approved:false});
const base=(raw)=>({observationBytes:raw,ledgerBytes:ledger([first]),transitionContexts:[previousContext],
 ledgerFloor:floor,witnessTrust});
const contexts=[base(firstWitness),base(secondObservation)];
const continuityFloor={sequence:1,head:entryA.entry_sha256};
const run=(entries=[entryA,entryB],ctx=contexts,external=continuityFloor,spent=[])=>
 verifyContinuity(continuities(entries),ctx,external,now,spent);

const rosterWitnessEntries=[
 {witness_id:witnessTrust.witnessId,spki_sha256:witnessTrust.spkiSha256,
 public_key_pem:witnessTrust.publicKeyPem,operator_domain:witnessTrust.operatorDomain,
 status:'ACTIVE'},
 {witness_id:'auxiliary-witness',spki_sha256:pin(3,'auxiliary-witness').spkiSha256,
 public_key_pem:pin(3,'auxiliary-witness').publicKeyPem,
 operator_domain:'auxiliary-domain',status:'REVOKED'}];
function signedRoster(seq,previousHash,list=rosterWitnessEntries,patch={}){
 const p={schema:'palaco.citadel.atelier.witness-trust-roster/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence:seq,previous_sha256:previousHash,
 root_signer_id:old.signerId,archive_operator_domain:'archive-owner',entries:list,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,...patch};
 return canonical({payload:p,signature:sign(p,pairs[0].privateKey,ROSTER)});
}
const signed1=signedRoster(1,null);
const rootTrust=old;
const rosterPin={sequence:1,head:sha(signed1)};
const examine=(chain=[signed1],pin=rosterPin,ctx=contexts,history=continuities([entryA,entryB]),
 contFloor=continuityFloor)=>
 verifyRevocationContinuity(history,ctx,contFloor,now,chain,rootTrust,pin,[]);
test('active signed witness root and exact independent roster pin retain HOLD',()=>{
 const x=examine();
 assert.equal(x.result,'EXACT_PINNED_ACTIVE_WITNESS_HISTORY_VERIFIED_FOR_MANUAL_REVIEW_ONLY');
 assert.equal(x.observation_count,2);assert.equal(x.root_activated,false);
 assert.equal(x.release_approved,false);
});
test('revoked witness quarantines all past observations, even valid signatures',()=>{
 const revoked=rosterWitnessEntries.map(x=>({...x}));
 revoked[0].status='REVOKED';
 const second=signedRoster(2,sha(signed1),revoked);
 assert.throws(()=>examine([signed1,second],{sequence:2,head:sha(second)}),/Revoked or missing current witness/);
});
test('independent latest pin rejects rollback and alternative signed roster head',()=>{
 const added=signedRoster(2,sha(signed1));
 assert.throws(()=>examine([signed1,added],rosterPin),/Latest signed roster pin/);
 assert.throws(()=>examine([signed1],{sequence:1,head:'f'.repeat(64)}),/Latest signed roster pin/);
 assert.throws(()=>examine([signed1],{sequence:0,head:null}),/Latest signed roster pin/);
});
test('signed roster cannot silently substitute an identity key or operator',()=>{
 const replaced=rosterWitnessEntries.map(x=>({...x}));
 replaced[0].spki_sha256=pin(3,'auxiliary-witness').spkiSha256;
 const malicious=signedRoster(1,null,replaced);
 assert.throws(()=>examine([malicious],{sequence:1,head:sha(malicious)}),/Invalid witness identity|duplicate|pin/);
 const sameKey={...contexts[1],witnessTrust:{...witnessTrust,operatorDomain:'wrong-operator'}};
 assert.throws(()=>examine(undefined,undefined,[contexts[0],sameKey]),/operator binding/);
});
test('tampered root signature and root revocation deny roster trust',()=>{
 const obj=JSON.parse(signed1);obj.payload.entries[0].status='REVOKED';
 assert.throws(()=>examine([canonical(obj)],{sequence:1,head:sha(canonical(obj))}),/signature/);
 assert.throws(()=>verifyRevocationContinuity(continuities([entryA,entryB]),
 contexts,continuityFloor,now,[signed1],{...rootTrust,status:'REVOKED'},rosterPin,[]),/active root/);
});
test('altered witness chronology and forged continuity GO fail before roster acceptance',()=>{
 const wrong=JSON.parse(continuities([entryA,entryB]));wrong.release_approved=true;
 assert.throws(()=>examine(undefined,undefined,undefined,canonical(wrong)),/Invalid or unauthorized/);
 const earlier=observation({observation_id:secondId,observed_at:'2026-11-29T08:20:00Z'});
 const checked=verifyWitness(ledger([first]),[previousContext],floor,now,earlier,witnessTrust,[]);
 const early=continuityEntry(checked,earlier,witnessTrust,2,entryA.entry_sha256);
 assert.throws(()=>examine(undefined,undefined,[contexts[0],base(earlier)],
 continuities([entryA,early])),/chronology/);
});
