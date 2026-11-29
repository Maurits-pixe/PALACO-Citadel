'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {DOMAIN:ROSTER}=require('./github-witness-trust-roster.cjs');
const {DOMAIN,verifyTransition}=require('./github-witness-root-transition.cjs');
const {verifyLedger,entryFor,entryHash}=require('./github-root-succession-ledger.cjs');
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
test('exact three-signature transition is recorded without root activation',()=>{
 const result=check();
 assert.equal(result.sequence,1);assert.equal(result.head,first.entry_sha256);
 assert.equal(result.root_activated,false);assert.equal(result.release_approved,false);
});
test('externally pinned minimum rejects rollback or divergent root history',()=>{
 assert.throws(()=>check([first],[previousContext],{sequence:2,head:'f'.repeat(64)}),/rollback/);
 assert.throws(()=>check([first],[previousContext],{sequence:1,head:'f'.repeat(64)}),/external pin/);
 assert.throws(()=>check([first],[previousContext],{sequence:0,head:null}),/nonzero/);
});
test('duplicate transition IDs and a competing successor from same old root are refused',()=>{
 const duplicate=entryFor(v,previousContext.transitionBytes,2,first.entry_sha256);
 assert.throws(()=>check([first,duplicate],[previousContext,previousContext]),/Replay|conflicting/);
 const fork={...duplicate,transition_id:'f'.repeat(64)};
 fork.entry_sha256=entryHash(fork);
 assert.throws(()=>check([first,fork],[previousContext,previousContext]),/conflicting|Noncontiguous/);
});
test('changed signed evidence, ledger hash or proof binding is rejected',()=>{
 const corrupted={...first,transition_sha256:'f'.repeat(64)};
 corrupted.entry_sha256=entryHash(corrupted);
 assert.throws(()=>check([corrupted],[previousContext],{sequence:1,head:corrupted.entry_sha256}),/mismatched original/);
 assert.throws(()=>check([{...first,entry_sha256:'f'.repeat(64)}]),/Invalid or reordered/);
 const altered={...previousContext,transitionBytes:Buffer.concat([proof(),Buffer.from(' ')])};
 assert.throws(()=>check([first],[altered]),/mismatched original/);
});
test('missing predecessor and noncanonical unauthorized ledger rejected',()=>{
 const wrong={...first,sequence:2};wrong.entry_sha256=entryHash(wrong);
 assert.throws(()=>check([wrong],[previousContext],{sequence:1,head:wrong.entry_sha256}),/Invalid or reordered/);
 const bytes=Buffer.concat([ledger([first]),Buffer.from(' ')]);
 assert.throws(()=>verifyLedger(bytes,[previousContext],floor,now),/Malformed/);
 const raised=JSON.parse(ledger([first]));raised.release_approved=true;
 assert.throws(()=>verifyLedger(canonical(raised),[previousContext],floor,now),/unauthorized/);
});
test('replayed proof reported by independent spent transition context is rejected',()=>{
 const ctx={...previousContext,externallySpentTransitionIds:[id]};
 assert.throws(()=>check([first],[ctx]),/replay/);
});
