'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {DOMAIN:ROSTER}=require('./github-witness-trust-roster.cjs');
const {DOMAIN,verifyTransition}=require('./github-witness-root-transition.cjs');
const {verifyLedger,entryFor,entryHash}=require('./github-root-succession-ledger.cjs');
const {verifyWitness,DOMAIN:WITNESS_DOMAIN}=require('./github-succession-ledger-witness.cjs');
const {entryFor:continuityEntry,entryHash:continuityHash,verifyContinuity}=require('./github-succession-witness-continuity.cjs');
const {verifyRevocationContinuity}=require('./github-witness-revocation-continuity.cjs');
const {verifyRevocationWitness,DOMAIN:REVOCATION_DOMAIN}=require('./github-revocation-head-witness.cjs');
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

const revocationKey=crypto.generateKeyPairSync('ed25519');
const revocationTrust={witnessId:'revocation-auditor',
 publicKeyPem:revocationKey.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(revocationKey.publicKey.export({type:'spki',format:'der'})),
 status:'ACTIVE',operatorDomain:'external-revocation-auditor',
 archiveOperatorDomain:'archive-owner'};
const revocationIds=rosterWitnessEntries.filter(x=>x.status==='REVOKED')
 .map(x=>({witness_id:x.witness_id,spki_sha256:x.spki_sha256}))
 .sort((a,b)=>a.witness_id.localeCompare(b.witness_id));
const observationIdRevocation='c'.repeat(64);
function witnessRevocation(patch={}){
 const p={schema:'palaco.citadel.atelier.revocation-head-witness/1',
 witness_id:revocationTrust.witnessId,observation_id:observationIdRevocation,
 roster_sequence:1,roster_sha256:sha(signed1),
 continuity_sequence:2,continuity_head_sha256:entryB.entry_sha256,
 revoked_key_count:revocationIds.length,revoked_keys_sha256:sha(canonical(revocationIds)),
 observed_at:'2026-11-29T08:45:00Z',
 action:'ACKNOWLEDGE_PINNED_REVOCATION_HEAD_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(REVOCATION_DOMAIN),canonical(p)]),
 revocationKey.privateKey).toString('base64url')});
}
const review=(raw=witnessRevocation(),trust=revocationTrust,rosters=[signed1],
 rosterFloor=rosterPin,used=[],history=continuities([entryA,entryB]),
 ctx=contexts,ctxFloor=continuityFloor)=>
 verifyRevocationWitness(history,ctx,ctxFloor,now,rosters,rootTrust,rosterFloor,
 raw,trust,used,[]);
test('separate revocation-head signer binds exact latest roster and continuity',()=>{
 const x=review();
 assert.equal(x.result,'PINNED_REVOCATION_HEAD_WITNESS_VERIFIED_FOR_MANUAL_REVIEW_ONLY');
 assert.equal(x.revoked_key_count,1);assert.equal(x.release_approved,false);
 assert.equal(x.root_activated,false);assert.equal(x.actual_independence_proven,false);
});
test('changed roster head, height, continuity head and revoked digest rejected',()=>{
 for(const patch of [{roster_sha256:'f'.repeat(64)},{roster_sequence:2},
 {continuity_head_sha256:'f'.repeat(64)},{revoked_keys_sha256:'f'.repeat(64)},
 {revoked_key_count:0}]){
  assert.throws(()=>review(witnessRevocation(patch)),/split-view/);
 }
});
test('latest independently pinned register prevents historical rollback and forks',()=>{
 assert.throws(()=>review(undefined,undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/Latest signed roster pin/);
 const nextRoster=signedRoster(2,sha(signed1));
 assert.throws(()=>review(undefined,undefined,[signed1,nextRoster],
 {sequence:2,head:sha(nextRoster)}),/split-view/);
});
test('replayed observation and forged authorization fail closed',()=>{
 assert.throws(()=>review(undefined,undefined,undefined,undefined,
 [observationIdRevocation]),/replay/);
 assert.throws(()=>review(witnessRevocation({release_approved:true})),/forged authority/);
 assert.throws(()=>review(witnessRevocation({remote_custody_proven:true})),/forged authority/);
});
test('revoked, duplicated root key or archive operator and stale time rejected',()=>{
 assert.throws(()=>review(undefined,{...revocationTrust,status:'REVOKED'}),/Missing independent/);
 assert.throws(()=>review(undefined,{...revocationTrust,operatorDomain:'archive-owner'}),/Missing independent/);
 assert.throws(()=>review(undefined,{...revocationTrust,spkiSha256:rootTrust.spkiSha256}),/Missing independent/);
 assert.throws(()=>review(witnessRevocation({observed_at:'2026-11-27T01:00:00Z'})),/Stale/);
 assert.throws(()=>review(witnessRevocation({observed_at:'2026-11-29T10:00:00Z'})),/future/);
});
test('modified signature, noncanonical bytes and corrupt witness history rejected',()=>{
 const changed=JSON.parse(witnessRevocation());changed.payload.observed_at='2026-11-29T08:46:00Z';
 assert.throws(()=>review(canonical(changed)),/signature/);
 assert.throws(()=>review(Buffer.concat([witnessRevocation(),Buffer.from(' ')])),/Noncanonical/);
 const bad=JSON.parse(continuities([entryA,entryB]));bad.release_approved=true;
 assert.throws(()=>review(undefined,undefined,undefined,undefined,[],
 canonical(bad)),/Invalid or unauthorized/);
});
