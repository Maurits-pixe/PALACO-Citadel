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
const {entryFor:lineageEntry,entryHash:lineageHash,verifyLineage}=require('./github-revocation-witness-lineage.cjs');
const {verifyCheckpointWitness,DOMAIN:CHECKPOINT_DOMAIN}=require('./github-revocation-lineage-checkpoint.cjs');
const {entryFor:continuityRecord,entryHash:recordHash,verifyContinuity:verifyCheckpointContinuity}=require('./github-revocation-checkpoint-continuity.cjs');
const {verifyAttestation,DOMAIN:ATTEST_DOMAIN}=require('./github-checkpoint-continuity-attestation.cjs');
const {entryFor:successionRecord,entryHash:successionHash,verifySuccession}=require('./github-attestation-succession-guard.cjs');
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

const firstSigned=witnessRevocation(),secondSigned=witnessRevocation({
 observation_id:'e'.repeat(64),observed_at:'2026-11-29T08:50:00Z'});
const firstVerified=review(firstSigned),secondVerified=review(secondSigned);
const l1=lineageEntry(firstVerified,firstSigned,revocationTrust,1,null);
const l2=lineageEntry(secondVerified,secondSigned,revocationTrust,2,l1.entry_sha256);
const lineage=(entries)=>canonical({schema:'palaco.citadel.atelier.revocation-witness-lineage/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,decision:'HOLD',publication:'DENY',release_approved:false});
const makeContext=(observationBytes)=>({observationBytes,continuityBytes:continuities([entryA,entryB]),
 continuityContexts:contexts,continuityFloor,rosterBytes:[signed1],rootTrust,
 witnessTrust:revocationTrust,spentContinuityIds:[]});
const proofs=[makeContext(firstSigned),makeContext(secondSigned)];
const lineageFloor={sequence:1,head:l1.entry_sha256};
const verifyLineageFixture=(items=[l1,l2],ctx=proofs,lFloor=lineageFloor,rFloor=rosterPin,spent=[])=>
 verifyLineage(lineage(items),ctx,lFloor,rFloor,now,spent);

const cpKey=crypto.generateKeyPairSync('ed25519');
const cpTrust={witnessId:'lineage-checkpoint-auditor',
 publicKeyPem:cpKey.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(cpKey.publicKey.export({type:'spki',format:'der'})),
 operatorDomain:'checkpoint-auditor-organization',archiveOperatorDomain:'archive-owner',
 status:'ACTIVE'};
const cpId='b'.repeat(64),originalLineage=lineage([l1,l2]);
function checkpoint(patch={}){
 const p={schema:'palaco.citadel.atelier.revocation-lineage-checkpoint-witness/1',
 witness_id:cpTrust.witnessId,observation_id:cpId,
 lineage_sha256:sha(originalLineage),lineage_sequence:2,
 lineage_head_sha256:l2.entry_sha256,roster_sequence:1,
 roster_sha256:sha(signed1),revocation_observation_count:2,
 observed_at:'2026-11-29T08:55:00Z',
 action:'ACKNOWLEDGE_PINNED_REVOCATION_LINEAGE_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(CHECKPOINT_DOMAIN),canonical(p)]),
  cpKey.privateKey).toString('base64url')});
}
function checkCheckpoint(raw=checkpoint(),trust=cpTrust,lineageBytes=originalLineage,
 ctx=proofs,lFloor=lineageFloor,rFloor=rosterPin,spent=[],spentRevocation=[]){
 return verifyCheckpointWitness(lineageBytes,ctx,lFloor,rFloor,now,raw,trust,spent,spentRevocation);
}

const cpFirst=checkpoint(),cpSecond=checkpoint({
 observation_id:'a'.repeat(64),observed_at:'2026-11-29T08:58:00Z'});
const validFirst=checkCheckpoint(cpFirst),validSecond=checkCheckpoint(cpSecond);
const record1=continuityRecord(validFirst,cpFirst,cpTrust,1,null);
const record2=continuityRecord(validSecond,cpSecond,cpTrust,2,record1.entry_sha256);
const history=records=>canonical({schema:'palaco.citadel.atelier.revocation-checkpoint-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries:records,
 decision:'HOLD',publication:'DENY',release_approved:false});
const context=observationBytes=>({
 observationBytes,lineageBytes:originalLineage,lineageContexts:proofs,
 lineageFloor,witnessTrust:cpTrust,spentRevocationIds:[]});
const histories=[context(cpFirst),context(cpSecond)];
const checkpointFloor={sequence:1,head:record1.entry_sha256};
const latestLineage={sequence:2,head:l2.entry_sha256};
const validateHistory=(records=[record1,record2],ctx=histories,
 floorPin=checkpointFloor,lineagePin=latestLineage,rPin=rosterPin,spent=[])=>
 verifyCheckpointContinuity(history(records),ctx,floorPin,lineagePin,rPin,now,spent);

const attesterKey=crypto.generateKeyPairSync('ed25519');
const attesterTrust={attesterId:'checkpoint-history-external-attester',
 publicKeyPem:attesterKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(attesterKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-checkpoint-custodian',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const attestationId='e'.repeat(64),chain=history([record1,record2]);
function signedAttestation(patch={}){
 const p={schema:'palaco.citadel.atelier.revocation-checkpoint-continuity-attestation/1',
  attester_id:attesterTrust.attesterId,attestation_id:attestationId,
  continuity_sha256:sha(chain),continuity_sequence:2,
  continuity_head_sha256:record2.entry_sha256,
  continuity_floor_sequence:checkpointFloor.sequence,
  continuity_floor_sha256:checkpointFloor.head,
  lineage_sequence:latestLineage.sequence,lineage_head_sha256:latestLineage.head,
  roster_sequence:rosterPin.sequence,roster_sha256:rosterPin.head,
  observation_count:2,observed_at:'2026-11-29T08:59:00Z',
  action:'ACKNOWLEDGE_PINNED_CHECKPOINT_CONTINUITY_FOR_REVIEW_ONLY',
  decision:'HOLD',publication:'DENY',release_approved:false,
  external_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(ATTEST_DOMAIN),canonical(p)]),
  attesterKey.privateKey).toString('base64url')});
}
const validateAttestation=(raw=signedAttestation(),trust=attesterTrust,bytes=chain,
 ctx=histories,cFloor=checkpointFloor,lFloor=latestLineage,rFloor=rosterPin,used=[],spent=[])=>
 verifyAttestation(bytes,ctx,cFloor,lFloor,rFloor,now,raw,trust,used,spent);

const attestationA=signedAttestation(),attestationB=signedAttestation({
 attestation_id:'a'.repeat(64),observed_at:'2026-11-29T08:59:30Z'});
const checkedA=validateAttestation(attestationA);
const checkedB=validateAttestation(attestationB);
const successionA=successionRecord(checkedA,attestationA,attesterTrust,1,null);
const successionB=successionRecord(checkedB,attestationB,attesterTrust,2,successionA.entry_sha256);
const successionDoc=rows=>canonical({
 schema:'palaco.citadel.atelier.checkpoint-attestation-succession/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries:rows,
 decision:'HOLD',publication:'DENY',release_approved:false});
const successionContext=attestationBytes=>({
 attestationBytes,historyBytes:chain,historyContexts:histories,
 continuityFloor:checkpointFloor,attesterTrust,spentCheckpointIds:[]});
const successionContexts=[successionContext(attestationA),successionContext(attestationB)];
const successionFloor={sequence:1,head:successionA.entry_sha256};
const latestContinuityPin={sequence:2,head:record2.entry_sha256};
const checkSuccession=(rows=[successionA,successionB],ctx=successionContexts,
 floorPin=successionFloor,continuityPin=latestContinuityPin,lineagePin=latestLineage,
 rosterFloor=rosterPin,spent=[])=>
 verifySuccession(successionDoc(rows),ctx,floorPin,continuityPin,lineagePin,
 rosterFloor,now,spent);
test('two signed attestations form a verifiable succession with HOLD and no root activation',()=>{
 const r=checkSuccession();
 assert.equal(r.result,'PINNED_ATTESTATION_SUCCESSION_VERIFIED_FOR_MANUAL_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.attestation_count,2);
 assert.equal(r.root_activated,false);assert.equal(r.release_approved,false);
});
test('replayed attestation ID, duplicate envelope and external spent ID fail closed',()=>{
 const dupe=successionRecord(checkedA,attestationA,attesterTrust,2,successionA.entry_sha256);
 assert.throws(()=>checkSuccession([successionA,dupe],
  [successionContexts[0],successionContexts[0]]),/Replayed/);
 assert.throws(()=>checkSuccession(undefined,undefined,undefined,undefined,undefined,
  undefined,['a'.repeat(64)]),/spent/);
});
test('rollback and diverging external minimum floor are rejected',()=>{
 assert.throws(()=>checkSuccession([successionA],[successionContexts[0]],
  {sequence:2,head:successionB.entry_sha256},
  {sequence:2,head:record2.entry_sha256}),/rollback/);
 assert.throws(()=>checkSuccession(undefined,undefined,
  {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>checkSuccession(undefined,undefined,
  {sequence:0,head:null}),/nonzero/);
});
test('conflicting continuity, lineage and roster latest pins reject split-view',()=>{
 assert.throws(()=>checkSuccession(undefined,undefined,undefined,
  {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>checkSuccession(undefined,undefined,undefined,undefined,
  {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>checkSuccession(undefined,undefined,undefined,undefined,
  undefined,{sequence:1,head:'f'.repeat(64)}),/split-view/);
});
test('silent signer key change, forged authorization and corrupted signed bytes refused',()=>{
 const substitute={...successionB,attester_spki_sha256:'f'.repeat(64)};
 substitute.entry_sha256=successionHash(substitute);
 const wrongTrust={...successionContexts[1],
  attesterTrust:{...attesterTrust,spkiSha256:'f'.repeat(64)}};
 assert.throws(()=>checkSuccession([successionA,substitute],
  [successionContexts[0],wrongTrust]),/key substitution/);
 const forged=JSON.parse(successionDoc([successionA,successionB]));
 forged.release_approved=true;
 assert.throws(()=>verifySuccession(canonical(forged),successionContexts,successionFloor,
  latestContinuityPin,latestLineage,rosterPin,now),/unauthorized/);
 const tampered={...successionContexts[1],
  attestationBytes:Buffer.concat([attestationB,Buffer.from(' ')])};
 assert.throws(()=>checkSuccession(undefined,[successionContexts[0],tampered]),/Missing original/);
});
test('clock rollback, invalid signed evidence and noncanonical history refused',()=>{
 const earlier=signedAttestation({attestation_id:'a'.repeat(64),
  observed_at:'2026-11-29T08:58:00Z'});
 const earlierVerified=validateAttestation(earlier);
 const earlierRecord=successionRecord(earlierVerified,earlier,attesterTrust,2,
  successionA.entry_sha256);
 assert.throws(()=>checkSuccession([successionA,earlierRecord],
  [successionContexts[0],successionContext(earlier)]),/chronology/);
 const modified=JSON.parse(attestationB);
 modified.payload.observed_at='2026-11-29T08:59:45Z';
 const doctored=canonical(modified);
 const second={...successionB,attestation_sha256:sha(doctored),
  observed_at:'2026-11-29T08:59:45Z'};
 second.entry_sha256=successionHash(second);
 assert.throws(()=>checkSuccession([successionA,second],
  [successionContexts[0],successionContext(doctored)]),/signature/);
 const bytes=Buffer.concat([successionDoc([successionA,successionB]),Buffer.from(' ')]);
 assert.throws(()=>verifySuccession(bytes,successionContexts,successionFloor,
  latestContinuityPin,latestLineage,rosterPin,now),/Noncanonical/);
});
