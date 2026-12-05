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
const {DOMAIN:TRUST_DOMAIN,verifyRosterChain:verifyAttesterRoster,verifyWithTrust}=require('./github-attester-trust-succession.cjs');
const {verifyTransition:verifyAttesterTransition,DOMAIN:TRANSITION_DOMAIN}=require('./github-attester-root-transition.cjs');
const {entryFor:ledgerEntry,entryHash:ledgerHash,verifyLedger:verifyAttesterLedger}=require('./github-attester-root-transition-ledger.cjs');
const {verifyWitness:verifyTransitionWitness,DOMAIN:LEDGER_WITNESS_DOMAIN}=require('./github-attester-transition-ledger-witness.cjs');
const {entryFor:continuityEntryFor,entryHash:continuityEntryHash,verifyContinuity:verifyTransitionWitnessContinuity}=require('./github-attester-transition-witness-continuity.cjs');
const {verifyCheckpoint:verifyContinuityCheckpoint,DOMAIN:CHECKPOINT_CONTINUITY_DOMAIN}=require('./github-attester-transition-continuity-checkpoint.cjs');
const {entryFor:successionCheckpointEntry,entryHash:successionCheckpointHash,verifySuccession:verifyCheckpointSuccession}=require('./github-transition-continuity-checkpoint-succession.cjs');
const {verifyWitness:verifySuccessionWitness,DOMAIN:SUCCESSION_WITNESS_DOMAIN}=require('./github-transition-checkpoint-succession-witness.cjs');
const {entryFor:lineageEntryFor,entryHash:lineageEntryHash,verifyLineage:verifyWitnessLineage}=require('./github-checkpoint-succession-witness-lineage.cjs');
const {verifyAttestation:verifyLineageAttestation,DOMAIN:LINEAGE_ATTESTATION_DOMAIN}=require('./github-checkpoint-witness-lineage-attestation.cjs');
const {entryFor:attestationSuccessionEntry,entryHash:attestationSuccessionHash,verifySuccession:verifyAttestationSuccession}=require('./github-checkpoint-lineage-attestation-succession.cjs');
const {verifyWitness:verifyAttestationSuccessionWitness,DOMAIN:ATTESTATION_SUCCESSION_WITNESS_DOMAIN}=require('./github-checkpoint-attestation-succession-witness.cjs');
const {entryFor:v45EntryFor,entryHash:v45EntryHash,verifyContinuity:v45VerifyContinuity}=require('./github-checkpoint-attestation-witness-continuity.cjs');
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

const trustWitnessKey=crypto.generateKeyPairSync('ed25519');
const trustRoot={...old,operatorDomain:'attester-trust-root',
 archiveOperatorDomain:'archive-owner'};
const trustWitness={witnessId:'attester-trust-witness',
 publicKeyPem:trustWitnessKey.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(trustWitnessKey.publicKey.export({type:'spki',format:'der'})),
 status:'ACTIVE',operatorDomain:'separate-roster-auditor'};
const attesterEntries=[{attester_id:attesterTrust.attesterId,
 spki_sha256:attesterTrust.spkiSha256,public_key_pem:attesterTrust.publicKeyPem,
 operator_domain:attesterTrust.operatorDomain,status:'ACTIVE'}];
function signedTrustRoster(sequence,prev,list=attesterEntries,patch={}){
 const p={schema:'palaco.citadel.atelier.attester-trust-roster/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence,previous_sha256:prev,
 root_signer_id:trustRoot.signerId,independent_witness_id:trustWitness.witnessId,
 archive_operator_domain:'archive-owner',entries:list,
 decision:'HOLD',publication:'DENY',release_approved:false,...patch};
 return canonical({payload:p,root_signature:sign(p,pairs[0].privateKey,TRUST_DOMAIN+'ROOT\n'),
 witness_signature:sign(p,trustWitnessKey.privateKey,TRUST_DOMAIN+'WITNESS\n')});
}
const trust1=signedTrustRoster(1,null);
const trustFloor={sequence:1,head:sha(trust1)};
const attestContexts=[successionContext(attestationA),successionContext(attestationB)];
const validSuccession=successionDoc([successionA,successionB]);
const checkTrust=(rosters=[trust1],latest=trustFloor,ctx=attestContexts,
 bytes=validSuccession,minimum=trustFloor)=>
 verifyWithTrust(bytes,ctx,successionFloor,latestContinuityPin,latestLineage,
 rosterPin,now,rosters,trustRoot,trustWitness,minimum,latest,[]);

const successorKey=crypto.generateKeyPairSync('ed25519');
const successorRoot={signerId:'successor-attester-root',
 publicKeyPem:successorKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(successorKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'successor-trust-organization',archiveOperatorDomain:'archive-owner',
 status:'ACTIVE'};
const secondWitnessKey=crypto.generateKeyPairSync('ed25519');
const separateWitness={witnessId:'attester-transition-external-observer',
 publicKeyPem:secondWitnessKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(secondWitnessKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'external-succession-auditor',status:'ACTIVE'};
function successorRoster(list=attesterEntries,patch={}){
 const p={schema:'palaco.citadel.atelier.attester-trust-roster/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence:1,previous_sha256:null,
 root_signer_id:successorRoot.signerId,independent_witness_id:trustWitness.witnessId,
 archive_operator_domain:'archive-owner',entries:list,
 decision:'HOLD',publication:'DENY',release_approved:false,...patch};
 return canonical({payload:p,
 root_signature:sign(p,successorKey.privateKey,TRUST_DOMAIN+'ROOT\n'),
 witness_signature:sign(p,trustWitnessKey.privateKey,TRUST_DOMAIN+'WITNESS\n')});
}
const successorBytes=successorRoster();
const nextFloor={sequence:1,head:sha(successorBytes)};
const transitionId='b'.repeat(64);
function transition(patch={},overrides={}){
 const p={schema:'palaco.citadel.atelier.attester-trust-root-transition/1',
 transition_id:transitionId,previous_roster_sequence:1,
 previous_roster_sha256:sha(trust1),successor_roster_sequence:1,
 successor_roster_sha256:sha(successorBytes),
 previous_root_spki_sha256:trustRoot.spkiSha256,
 successor_root_spki_sha256:successorRoot.spkiSha256,
 independent_witness_id:separateWitness.witnessId,
 witness_spki_sha256:separateWitness.spkiSha256,
 archive_operator_domain:'archive-owner',
 issued_at:'2026-11-29T08:00:00Z',expires_at:'2026-11-29T10:00:00Z',
 action:'ACKNOWLEDGE_ATTESTER_ROOT_TRANSITION_FOR_MANUAL_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,...patch};
 return canonical({payload:p,
 previous_signature:sign(p,pairs[0].privateKey,TRANSITION_DOMAIN+'PREVIOUS_ROOT\n'),
 successor_signature:sign(p,successorKey.privateKey,TRANSITION_DOMAIN+'SUCCESSOR_ROOT\n'),
 witness_signature:sign(p,secondWitnessKey.privateKey,TRANSITION_DOMAIN+'WITNESS\n'),
 ...overrides});
}
const inspectTransition=(proof=transition(),prev=[trust1],succ=[successorBytes],
 before=trustRoot,after=successorRoot,rosterSigner=trustWitness,observer=separateWitness,
 beforeFloor=trustFloor,beforePin=trustFloor,afterFloor=nextFloor,afterPin=nextFloor,
 used=[])=>verifyAttesterTransition(prev,succ,before,after,rosterSigner,observer,
 beforeFloor,beforePin,afterFloor,afterPin,proof,now,used);

const thirdKey=crypto.generateKeyPairSync('ed25519');
const thirdRoot={signerId:'third-attester-root',
 publicKeyPem:thirdKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(thirdKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'third-trust-organization',archiveOperatorDomain:'archive-owner',
 status:'ACTIVE'};
const thirdRoster=(()=>{
 const p={schema:'palaco.citadel.atelier.attester-trust-roster/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence:1,previous_sha256:null,
 root_signer_id:thirdRoot.signerId,independent_witness_id:trustWitness.witnessId,
 archive_operator_domain:'archive-owner',entries:attesterEntries,
 decision:'HOLD',publication:'DENY',release_approved:false};
 return canonical({payload:p,root_signature:sign(p,thirdKey.privateKey,TRUST_DOMAIN+'ROOT\n'),
 witness_signature:sign(p,trustWitnessKey.privateKey,TRUST_DOMAIN+'WITNESS\n')});
})();
const thirdFloor={sequence:1,head:sha(thirdRoster)};
function secondTransition(patch={}){
 const p={schema:'palaco.citadel.atelier.attester-trust-root-transition/1',
 transition_id:'c'.repeat(64),previous_roster_sequence:1,
 previous_roster_sha256:sha(successorBytes),
 successor_roster_sequence:1,successor_roster_sha256:sha(thirdRoster),
 previous_root_spki_sha256:successorRoot.spkiSha256,
 successor_root_spki_sha256:thirdRoot.spkiSha256,
 independent_witness_id:separateWitness.witnessId,
 witness_spki_sha256:separateWitness.spkiSha256,
 archive_operator_domain:'archive-owner',
 issued_at:'2026-11-29T08:05:00Z',expires_at:'2026-11-29T10:00:00Z',
 action:'ACKNOWLEDGE_ATTESTER_ROOT_TRANSITION_FOR_MANUAL_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,...patch};
 return canonical({payload:p,
 previous_signature:sign(p,successorKey.privateKey,TRANSITION_DOMAIN+'PREVIOUS_ROOT\n'),
 successor_signature:sign(p,thirdKey.privateKey,TRANSITION_DOMAIN+'SUCCESSOR_ROOT\n'),
 witness_signature:sign(p,secondWitnessKey.privateKey,TRANSITION_DOMAIN+'WITNESS\n')});
}
const context1={transitionBytes:transition(),previousBytes:[trust1],
 successorBytes:[successorBytes],previousRoot:trustRoot,successorRoot,
 rosterWitness:trustWitness,independentWitness:separateWitness,
 previousFloor:trustFloor,previousLatestPin:trustFloor,
 successorFloor:nextFloor,successorLatestPin:nextFloor};
const context2={transitionBytes:secondTransition(),previousBytes:[successorBytes],
 successorBytes:[thirdRoster],previousRoot:successorRoot,successorRoot:thirdRoot,
 rosterWitness:trustWitness,independentWitness:separateWitness,
 previousFloor:nextFloor,previousLatestPin:nextFloor,
 successorFloor:thirdFloor,successorLatestPin:thirdFloor};
const verified1=verifyAttesterTransition(context1.previousBytes,context1.successorBytes,
 trustRoot,successorRoot,trustWitness,separateWitness,trustFloor,trustFloor,
 nextFloor,nextFloor,context1.transitionBytes,now);
const verified2=verifyAttesterTransition(context2.previousBytes,context2.successorBytes,
 successorRoot,thirdRoot,trustWitness,separateWitness,nextFloor,nextFloor,
 thirdFloor,thirdFloor,context2.transitionBytes,now);
const row1=ledgerEntry(verified1,context1.transitionBytes,1,null);
const row2=ledgerEntry(verified2,context2.transitionBytes,2,row1.entry_sha256);
const signedLedger=(items)=>canonical({
 schema:'palaco.citadel.atelier.attester-root-transition-ledger/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries:items,
 decision:'HOLD',publication:'DENY',release_approved:false});
const pinnedFloor={sequence:1,head:row1.entry_sha256};
const inspectLedger=(rows=[row1,row2],contexts=[context1,context2],floor=pinnedFloor,
 spent=[])=>verifyAttesterLedger(signedLedger(rows),contexts,floor,now,spent);

const auditKey=crypto.generateKeyPairSync('ed25519');
const auditTrust={witnessId:'attester-transition-ledger-external-auditor',
 publicKeyPem:auditKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(auditKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-transition-ledger-reviewer',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const ledgerBytes=signedLedger([row1,row2]),auditId='e'.repeat(64);
function witnessLedger(patch={}){
 const p={schema:'palaco.citadel.atelier.attester-transition-ledger-witness/1',
 witness_id:auditTrust.witnessId,observation_id:auditId,
 ledger_sha256:sha(ledgerBytes),ledger_sequence:2,
 ledger_head_sha256:row2.entry_sha256,
 minimum_sequence:1,minimum_head_sha256:row1.entry_sha256,
 initial_root_spki_sha256:trustRoot.spkiSha256,
 latest_candidate_root_spki_sha256:thirdRoot.spkiSha256,
 transition_count:2,observed_at:'2026-11-29T08:30:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTER_TRANSITION_LEDGER_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(LEDGER_WITNESS_DOMAIN),canonical(p)]),
 auditKey.privateKey).toString('base64url')});
}
const verifyAudit=(raw=witnessLedger(),pin=auditTrust,bytes=ledgerBytes,
 floor=pinnedFloor,ctx=[context1,context2],spent=[],spentTransitions=[])=>
 verifyTransitionWitness(bytes,ctx,floor,now,raw,pin,spent,spentTransitions);

const auditFirstSigned=witnessLedger();
const auditSecondSigned=witnessLedger({observation_id:'a'.repeat(64),
 observed_at:'2026-11-29T08:35:00Z'});
const checkedFirst=verifyAudit(auditFirstSigned),checkedSecond=verifyAudit(auditSecondSigned);
const continuity1=continuityEntryFor(checkedFirst,auditFirstSigned,auditTrust,1,null);
const continuity2=continuityEntryFor(checkedSecond,auditSecondSigned,auditTrust,2,continuity1.entry_sha256);
const signedContinuity=entries=>canonical({
 schema:'palaco.citadel.atelier.attester-transition-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const auditContext=observationBytes=>({observationBytes,ledgerBytes,
 transitionContexts:[context1,context2],witnessTrust:auditTrust,spentTransitions:[]});
const contextsContinuity=[auditContext(auditFirstSigned),auditContext(auditSecondSigned)];
const floorContinuity={sequence:1,head:continuity1.entry_sha256};
const latestLedgerPin={sequence:2,head:row2.entry_sha256};
const verifyHistory=(entries=[continuity1,continuity2],contexts=contextsContinuity,
 floor=floorContinuity,latest=latestLedgerPin,spent=[])=>
 verifyTransitionWitnessContinuity(signedContinuity(entries),contexts,floor,latest,now,spent);

const checkpointWitnessKey=crypto.generateKeyPairSync('ed25519');
const checkpointWitnessTrust={witnessId:'attester-continuity-checkpoint-separate-auditor',
 publicKeyPem:checkpointWitnessKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(checkpointWitnessKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-continuity-checkpoint-reviewer',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const continuityBytes=signedContinuity([continuity1,continuity2]);
const checkpointObservationId='d'.repeat(64);
function continuityCheckpoint(patch={}){
 const p={schema:'palaco.citadel.atelier.attester-transition-witness-continuity-checkpoint/1',
  checkpoint_id:checkpointObservationId,witness_id:checkpointWitnessTrust.witnessId,
  continuity_sha256:sha(continuityBytes),continuity_sequence:2,
  continuity_head_sha256:continuity2.entry_sha256,
  continuity_floor_sequence:floorContinuity.sequence,
  continuity_floor_sha256:floorContinuity.head,
  ledger_sequence:latestLedgerPin.sequence,
  ledger_head_sha256:latestLedgerPin.head,
  latest_candidate_root_spki_sha256:thirdRoot.spkiSha256,observation_count:2,
  observed_at:'2026-11-29T08:40:00Z',
  action:'ACKNOWLEDGE_PINNED_ATTESTER_TRANSITION_WITNESS_CONTINUITY_FOR_REVIEW_ONLY',
  decision:'HOLD',publication:'DENY',release_approved:false,
  remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(CHECKPOINT_CONTINUITY_DOMAIN),canonical(p)]),
  checkpointWitnessKey.privateKey).toString('base64url')});
}
const checkContinuityCheckpoint=(raw=continuityCheckpoint(),trust=checkpointWitnessTrust,
 bytes=continuityBytes,contexts=contextsContinuity,floor=floorContinuity,
 newest=latestLedgerPin,spent=[],spentObservations=[])=>
 verifyContinuityCheckpoint(bytes,contexts,floor,newest,now,raw,trust,spent,spentObservations);

const successionCheckpointFirst=continuityCheckpoint();
const successionCheckpointSecond=continuityCheckpoint({
 checkpoint_id:'b'.repeat(64),observed_at:'2026-11-29T08:45:00Z'});
const successionCheckedFirst=checkContinuityCheckpoint(successionCheckpointFirst);
const successionCheckedSecond=checkContinuityCheckpoint(successionCheckpointSecond);
const successionCheckpointOne=successionCheckpointEntry(successionCheckedFirst,
 successionCheckpointFirst,checkpointWitnessTrust,1,null);
const successionCheckpointTwo=successionCheckpointEntry(successionCheckedSecond,
 successionCheckpointSecond,checkpointWitnessTrust,2,successionCheckpointOne.entry_sha256);
const successionCheckpointDoc=entries=>canonical({
 schema:'palaco.citadel.atelier.transition-continuity-checkpoint-succession/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const successionCheckpointContext=checkpointBytes=>({
 checkpointBytes,continuityBytes,continuityContexts:contextsContinuity,
 checkpointTrust:checkpointWitnessTrust,spentObservationIds:[]});
const successionCheckpointContexts=[
 successionCheckpointContext(successionCheckpointFirst),
 successionCheckpointContext(successionCheckpointSecond)];
const successionCheckpointFloor={sequence:1,head:successionCheckpointOne.entry_sha256};
const latestContinuityCheckpointPin={sequence:2,head:continuity2.entry_sha256};
const runCheckpointSuccession=(entries=[successionCheckpointOne,successionCheckpointTwo],
 contexts=successionCheckpointContexts,floor=successionCheckpointFloor,
 latestContinuity=latestContinuityCheckpointPin,latestLedger=latestLedgerPin,
 spent=[])=>verifyCheckpointSuccession(successionCheckpointDoc(entries),contexts,
 floor,latestContinuity,latestLedger,now,spent);

const reviewerKey=crypto.generateKeyPairSync('ed25519');
const reviewerTrust={witnessId:'checkpoint-succession-third-layer-witness',
 publicKeyPem:reviewerKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(reviewerKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'checkpoint-succession-external-reviewer',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const originalSuccessionBytes=successionCheckpointDoc([
 successionCheckpointOne,successionCheckpointTwo]);
const reviewerObservationId='9'.repeat(64);
function signedSuccessionWitness(patch={}){
 const p={schema:'palaco.citadel.atelier.transition-checkpoint-succession-witness/1',
 witness_id:reviewerTrust.witnessId,observation_id:reviewerObservationId,
 succession_sha256:sha(originalSuccessionBytes),succession_sequence:2,
 succession_head_sha256:successionCheckpointTwo.entry_sha256,
 succession_floor_sequence:successionCheckpointFloor.sequence,
 succession_floor_sha256:successionCheckpointFloor.head,
 continuity_sequence:latestContinuityCheckpointPin.sequence,
 continuity_head_sha256:latestContinuityCheckpointPin.head,
 ledger_sequence:latestLedgerPin.sequence,ledger_head_sha256:latestLedgerPin.head,
 latest_candidate_root_spki_sha256:thirdRoot.spkiSha256,checkpoint_count:2,
 observed_at:'2026-11-29T08:50:00Z',
 action:'ACKNOWLEDGE_PINNED_TRANSITION_CHECKPOINT_SUCCESSION_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(SUCCESSION_WITNESS_DOMAIN),canonical(p)]),
  reviewerKey.privateKey).toString('base64url')});
}
const reviewSuccession=(proof=signedSuccessionWitness(),trust=reviewerTrust,
 bytes=originalSuccessionBytes,contexts=successionCheckpointContexts,
 floor=successionCheckpointFloor,latestContinuity=latestContinuityCheckpointPin,
 latestLedger=latestLedgerPin,spent=[],spentCheckpoints=[])=>
 verifySuccessionWitness(bytes,contexts,floor,latestContinuity,latestLedger,
 now,proof,trust,spent,spentCheckpoints);

const lineageWitnessOne=signedSuccessionWitness();
const lineageWitnessTwo=signedSuccessionWitness({
 observation_id:'8'.repeat(64),observed_at:'2026-11-29T08:55:00Z'});
const lineageVerifiedOne=reviewSuccession(lineageWitnessOne);
const lineageVerifiedTwo=reviewSuccession(lineageWitnessTwo);
const lineageOne=lineageEntryFor(lineageVerifiedOne,lineageWitnessOne,reviewerTrust,1,null);
const lineageTwo=lineageEntryFor(lineageVerifiedTwo,lineageWitnessTwo,reviewerTrust,2,lineageOne.entry_sha256);
const witnessLineageDoc=entries=>canonical({
 schema:'palaco.citadel.atelier.checkpoint-succession-witness-lineage/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const lineageContext=observationBytes=>({
 observationBytes,successionBytes:originalSuccessionBytes,
 successionContexts:successionCheckpointContexts,witnessTrust:reviewerTrust,
 spentCheckpoints:[]});
const lineageContexts=[lineageContext(lineageWitnessOne),lineageContext(lineageWitnessTwo)];
const witnessLineageFloor={sequence:1,head:lineageOne.entry_sha256};
const latestSuccessionPin={sequence:2,head:successionCheckpointTwo.entry_sha256};
const validateWitnessLineage=(entries=[lineageOne,lineageTwo],contexts=lineageContexts,
 floor=witnessLineageFloor,successionPin=latestSuccessionPin,
 continuityPin=latestContinuityCheckpointPin,ledgerPin=latestLedgerPin,spent=[])=>
 verifyWitnessLineage(witnessLineageDoc(entries),contexts,floor,successionPin,
 continuityPin,ledgerPin,now,spent);

const lineageAttestorKey=crypto.generateKeyPairSync('ed25519');
const lineageAttestorTrust={attesterId:'checkpoint-lineage-separate-final-attestor',
 publicKeyPem:lineageAttestorKey.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(lineageAttestorKey.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'checkpoint-lineage-independent-attestor',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const originalLineageBytes=witnessLineageDoc([lineageOne,lineageTwo]);
const attestationIdentifier='7'.repeat(64);
function signedLineageAttestation(patch={}){
 const p={schema:'palaco.citadel.atelier.checkpoint-witness-lineage-attestation/1',
 attestation_id:attestationIdentifier,attester_id:lineageAttestorTrust.attesterId,
 lineage_sha256:sha(originalLineageBytes),lineage_sequence:2,
 lineage_head_sha256:lineageTwo.entry_sha256,
 lineage_floor_sequence:witnessLineageFloor.sequence,
 lineage_floor_sha256:witnessLineageFloor.head,
 succession_sequence:latestSuccessionPin.sequence,
 succession_head_sha256:latestSuccessionPin.head,
 continuity_sequence:latestContinuityCheckpointPin.sequence,
 continuity_head_sha256:latestContinuityCheckpointPin.head,
 ledger_sequence:latestLedgerPin.sequence,ledger_head_sha256:latestLedgerPin.head,
 latest_candidate_root_spki_sha256:thirdRoot.spkiSha256,
 observation_count:2,observed_at:'2026-11-29T08:58:00Z',
 action:'ACKNOWLEDGE_PINNED_CHECKPOINT_WITNESS_LINEAGE_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(LINEAGE_ATTESTATION_DOMAIN),canonical(p)]),
 lineageAttestorKey.privateKey).toString('base64url')});
}
const verifyFinalAttestation=(proof=signedLineageAttestation(),trust=lineageAttestorTrust,
 bytes=originalLineageBytes,contexts=lineageContexts,floor=witnessLineageFloor,
 succession=latestSuccessionPin,continuity=latestContinuityCheckpointPin,
 ledger=latestLedgerPin,spent=[],spentWitnesses=[])=>
 verifyLineageAttestation(bytes,contexts,floor,succession,continuity,ledger,now,
 proof,trust,spent,spentWitnesses);

const v43AttestationA=signedLineageAttestation();
const v43AttestationB=signedLineageAttestation({
 attestation_id:'6'.repeat(64),observed_at:'2026-11-29T08:59:30Z'});
const v43VerifiedA=verifyFinalAttestation(v43AttestationA);
const v43VerifiedB=verifyFinalAttestation(v43AttestationB);
const v43EntryA=attestationSuccessionEntry(v43VerifiedA,v43AttestationA,lineageAttestorTrust,1,null);
const v43EntryB=attestationSuccessionEntry(v43VerifiedB,v43AttestationB,lineageAttestorTrust,2,v43EntryA.entry_sha256);
const v43Document=rows=>canonical({
 schema:'palaco.citadel.atelier.checkpoint-lineage-attestation-succession/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries:rows,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v43Context=attestationBytes=>({
 attestationBytes,lineageBytes:originalLineageBytes,
 lineageContexts,attesterTrust:lineageAttestorTrust,spentWitnesses:[]});
const v43Contexts=[v43Context(v43AttestationA),v43Context(v43AttestationB)];
const v43Floor={sequence:1,head:v43EntryA.entry_sha256};
const v43LineagePin={sequence:2,head:lineageTwo.entry_sha256};
const v43Check=(rows=[v43EntryA,v43EntryB],contexts=v43Contexts,
 floor=v43Floor,lineage=v43LineagePin,succession=latestSuccessionPin,
 continuity=latestContinuityCheckpointPin,ledger=latestLedgerPin,spent=[])=>
 verifyAttestationSuccession(v43Document(rows),contexts,floor,lineage,succession,
 continuity,ledger,now,spent);

const v44Key=crypto.generateKeyPairSync('ed25519');
const v44Trust={witnessId:'checkpoint-attestation-succession-external-reviewer',
 publicKeyPem:v44Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v44Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'checkpoint-attestation-succession-observer',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const v44Bytes=v43Document([v43EntryA,v43EntryB]);
const v44ObservationId='5'.repeat(64);
function v44Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.checkpoint-attestation-succession-witness/1',
 observation_id:v44ObservationId,witness_id:v44Trust.witnessId,
 attestation_succession_sha256:sha(v44Bytes),
 attestation_succession_sequence:2,
 attestation_succession_head_sha256:v43EntryB.entry_sha256,
 attestation_succession_floor_sequence:v43Floor.sequence,
 attestation_succession_floor_sha256:v43Floor.head,
 lineage_sequence:v43LineagePin.sequence,lineage_head_sha256:v43LineagePin.head,
 checkpoint_succession_sequence:latestSuccessionPin.sequence,
 checkpoint_succession_head_sha256:latestSuccessionPin.head,
 continuity_sequence:latestContinuityCheckpointPin.sequence,
 continuity_head_sha256:latestContinuityCheckpointPin.head,
 transition_ledger_sequence:latestLedgerPin.sequence,
 transition_ledger_head_sha256:latestLedgerPin.head,
 latest_candidate_root_spki_sha256:thirdRoot.spkiSha256,
 attestation_count:2,observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_CHECKPOINT_ATTESTATION_SUCCESSION_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(ATTESTATION_SUCCESSION_WITNESS_DOMAIN),canonical(p)]),
 v44Key.privateKey).toString('base64url')});
}
const verifyV44=(proof=v44Proof(),trust=v44Trust,bytes=v44Bytes,
 contexts=v43Contexts,floor=v43Floor,lineage=v43LineagePin,
 checkpoints=latestSuccessionPin,continuity=latestContinuityCheckpointPin,
 ledger=latestLedgerPin,spent=[],spentAttestations=[])=>
 verifyAttestationSuccessionWitness(bytes,contexts,floor,lineage,checkpoints,
 continuity,ledger,now,proof,trust,spent,spentAttestations);

const v45WitnessA=v44Proof({observed_at:'2026-11-29T08:59:58Z'});
const v45WitnessB=v44Proof({observation_id:'4'.repeat(64),
 observed_at:'2026-11-29T09:00:00Z'});
const v45CheckedA=verifyV44(v45WitnessA),v45CheckedB=verifyV44(v45WitnessB);
const v45EntryA=v45EntryFor(v45CheckedA,v45WitnessA,v44Trust,1,null);
const v45EntryB=v45EntryFor(v45CheckedB,v45WitnessB,v44Trust,2,v45EntryA.entry_sha256);
const v45Document=entries=>canonical({
 schema:'palaco.citadel.atelier.checkpoint-attestation-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v45Context=observationBytes=>({
 observationBytes,attestationSuccessionBytes:v44Bytes,
 attestationContexts:v43Contexts,witnessTrust:v44Trust,spentAttestations:[]});
const v45Contexts=[v45Context(v45WitnessA),v45Context(v45WitnessB)];
const v45Floor={sequence:1,head:v45EntryA.entry_sha256};
const v45LatestAttestation={sequence:2,head:v43EntryB.entry_sha256};
const v45Check=(entries=[v45EntryA,v45EntryB],contexts=v45Contexts,
 floor=v45Floor,attestations=v45LatestAttestation,lineage=v43LineagePin,
 checkpoints=latestSuccessionPin,continuity=latestContinuityCheckpointPin,
 ledger=latestLedgerPin,spent=[])=>
 v45VerifyContinuity(v45Document(entries),contexts,floor,attestations,lineage,
 checkpoints,continuity,ledger,now,spent);
test('two signed attestation witnesses form a hash-linked HOLD-only continuity',()=>{
 const r=v45Check();
 assert.equal(r.result,'PINNED_CHECKPOINT_ATTESTATION_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.observation_count,2);
 assert.equal(r.root_activated,false);assert.equal(r.transfer_performed,false);
 assert.equal(r.release_approved,false);
});
test('replayed observation, original envelope or externally spent ID fail closed',()=>{
 const duplicate=v45EntryFor(v45CheckedA,v45WitnessA,v44Trust,2,v45EntryA.entry_sha256);
 assert.throws(()=>v45Check([v45EntryA,duplicate],[v45Contexts[0],v45Contexts[0]]),
 /Replayed/);
 assert.throws(()=>v45Check(undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,['4'.repeat(64)]),/spent/);
});
test('minimum continuity floor and all five external latest pins prevent rollback and split-view',()=>{
 assert.throws(()=>v45Check([v45EntryA],[v45Contexts[0]],
 {sequence:2,head:v45EntryB.entry_sha256}),/rollback/);
 assert.throws(()=>v45Check(undefined,undefined,{sequence:1,head:'f'.repeat(64)}),
 /divergent/);
 assert.throws(()=>v45Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v45Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v45Check(undefined,undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v45Check(undefined,undefined,undefined,undefined,undefined,
 undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v45Check(undefined,undefined,undefined,undefined,undefined,
 undefined,undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('tampered upstream attestation evidence and forged authorization cannot pass',()=>{
 const altered={...v45Contexts[1],attestationSuccessionBytes:canonical({
 ...JSON.parse(v44Bytes),release_approved:true})};
 assert.throws(()=>v45Check(undefined,[v45Contexts[0],altered]),
 /unauthorized|fork|rollback/);
 const forged=canonical({...JSON.parse(v45Document([v45EntryA,v45EntryB])),
 release_approved:true});
 assert.throws(()=>v45VerifyContinuity(forged,v45Contexts,v45Floor,
 v45LatestAttestation,v43LineagePin,latestSuccessionPin,
 latestContinuityCheckpointPin,latestLedgerPin,now),/unauthorized/);
 const missing={...v45EntryB,observation_sha256:'f'.repeat(64)};
 missing.entry_sha256=v45EntryHash(missing);
 assert.throws(()=>v45Check([v45EntryA,missing]),/Missing original/);
});
test('signer substitution, signed time reversal and broken hash link are denied',()=>{
 const swapped={...v45EntryB,witness_spki_sha256:'f'.repeat(64)};
 swapped.entry_sha256=v45EntryHash(swapped);
 const wrongContext={...v45Contexts[1],witnessTrust:{
 ...v44Trust,spkiSha256:'f'.repeat(64)}};
 assert.throws(()=>v45Check([v45EntryA,swapped],
 [v45Contexts[0],wrongContext]),/key substitution/);
 const earlier=v44Proof({observation_id:'4'.repeat(64),
 observed_at:'2026-11-29T08:59:57Z'});
 const earlierVerified=verifyV44(earlier);
 const earlierRow=v45EntryFor(earlierVerified,earlier,v44Trust,2,v45EntryA.entry_sha256);
 assert.throws(()=>v45Check([v45EntryA,earlierRow],
 [v45Contexts[0],v45Context(earlier)]),/chronology/);
 const broken={...v45EntryB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v45EntryHash(broken);
 assert.throws(()=>v45Check([v45EntryA,broken]),/hash linkage/);
});
test('original Ed25519 signature mutation, noncanonical continuity and zero floor rejected',()=>{
 const modified=JSON.parse(v45WitnessB);
 modified.payload.observed_at='2026-11-29T08:59:59Z';
 const unsigned=canonical(modified);
 const row={...v45EntryB,observation_sha256:sha(unsigned),
 observed_at:'2026-11-29T08:59:59Z'};
 row.entry_sha256=v45EntryHash(row);
 assert.throws(()=>v45Check([v45EntryA,row],
 [v45Contexts[0],v45Context(unsigned)]),/signature/);
 const trailing=Buffer.concat([v45Document([v45EntryA,v45EntryB]),Buffer.from(' ')]);
 assert.throws(()=>v45VerifyContinuity(trailing,v45Contexts,v45Floor,
 v45LatestAttestation,v43LineagePin,latestSuccessionPin,
 latestContinuityCheckpointPin,latestLedgerPin,now),/Noncanonical/);
 assert.throws(()=>v45Check(undefined,undefined,{sequence:0,head:null}),
 /nonzero/);
});


const {verifyCheckpoint:v46VerifyCheckpoint,DOMAIN:V46_DOMAIN}=
 require('./github-checkpoint-attestation-witness-continuity-checkpoint.cjs');
const v46Key=crypto.generateKeyPairSync('ed25519');
const v46Trust={signerId:'external-checkpoint-signer',
 publicKeyPem:v46Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v46Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'checkpoint-separate-reviewer',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
const v46History=v45Document([v45EntryA,v45EntryB]);
const v46Head={sequence:2,head:v45EntryB.entry_sha256};
function v46Proof(patch={},key=v46Key.privateKey){
 const payload={
 schema:'palaco.citadel.atelier.checkpoint-attestation-witness-continuity-checkpoint/1',
 checkpoint_id:'3'.repeat(64),signer_id:v46Trust.signerId,
 history_sha256:sha(v46History),history_sequence:2,
 history_head_sha256:v45EntryB.entry_sha256,
 history_floor_sequence:v45Floor.sequence,history_floor_sha256:v45Floor.head,
 attestation_succession_sequence:v45LatestAttestation.sequence,
 attestation_succession_head_sha256:v45LatestAttestation.head,
 lineage_sequence:v43LineagePin.sequence,lineage_head_sha256:v43LineagePin.head,
 checkpoint_succession_sequence:latestSuccessionPin.sequence,
 checkpoint_succession_head_sha256:latestSuccessionPin.head,
 continuity_sequence:latestContinuityCheckpointPin.sequence,
 continuity_head_sha256:latestContinuityCheckpointPin.head,
 transition_ledger_sequence:latestLedgerPin.sequence,
 transition_ledger_head_sha256:latestLedgerPin.head,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V46_DOMAIN),canonical(payload)]),key).toString('base64url')});
}
const v46Check=(proof=v46Proof(),trust=v46Trust,history=v46History,
 contexts=v45Contexts,floor=v45Floor,att=v45LatestAttestation,
 lineage=v43LineagePin,checkpoints=latestSuccessionPin,
 continuity=latestContinuityCheckpointPin,ledger=latestLedgerPin,
 head=v46Head,spent=[])=>
 v46VerifyCheckpoint(history,contexts,floor,att,lineage,checkpoints,
 continuity,ledger,now,proof,trust,head,spent);
test('v7.46 separately signed entire original witness history remains HOLD/DENY',()=>{
 const r=v46Check();
 assert.equal(r.result,'PINNED_WITNESS_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.history_sha256,sha(v46History));
 assert.equal(r.history_head_sha256,v45EntryB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
 assert.equal(r.evidence_usable,false);
});
test('v7.46 rejects substituted history bytes and independently pinned rollback',()=>{
 const tampered=canonical({...JSON.parse(v46History),release_approved:true});
 assert.throws(()=>v46Check(undefined,undefined,tampered),/unauthorized/);
 assert.throws(()=>v46Check(undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,undefined,undefined,
 {sequence:1,head:v45EntryA.entry_sha256}),/split-view/);
});
test('v7.46 detects Ed25519 signature alteration and unauthorized GO',()=>{
 const invalid=JSON.parse(v46Proof());
 invalid.payload.observed_at='2026-11-29T08:59:59Z';
 assert.throws(()=>v46Check(canonical(invalid)),/signature/);
 assert.throws(()=>v46Check(v46Proof({release_approved:true})),/HOLD boundary/);
});
test('v7.46 rejects signer overlap, incorrect key and reused checkpoint IDs',()=>{
 assert.throws(()=>v46Check(undefined,{
 ...v46Trust,operatorDomain:v44Trust.operatorDomain}),/overlaps/);
 assert.throws(()=>v46Check(undefined,{...v46Trust,
 spkiSha256:'0'.repeat(64)}),/SPKI pin/);
 assert.throws(()=>v46Check(undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,undefined,undefined,undefined,
 undefined,['3'.repeat(64)]),/replay/);
});
test('v7.46 rejects external anchor divergence, noncanonical and stale proof',()=>{
 assert.throws(()=>v46Check(v46Proof({transition_ledger_head_sha256:'f'.repeat(64)})),
 /anchored pins/);
 assert.throws(()=>v46Check(Buffer.concat([v46Proof(),Buffer.from(' ')])),
 /Noncanonical/);
 assert.throws(()=>v46Check(v46Proof({observed_at:'2026-11-20T09:00:00Z'})),
 /Stale/);
});


const {verifyPublicationReceipts:v47Verify,DOMAIN:V47_DOMAIN}=
 require('./github-checkpoint-publication-receipts.cjs');
const v47Keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
const v47Trusts=v47Keys.map((key,i)=>({
 custodianId:'external-archive-'+(i+1),
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-archive-'+(i+1),
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'}));
const v47Checkpoint=v46Proof();
const v47Digest='b'.repeat(64);
function v47Receipt(i,patch={},key=v47Keys[i].privateKey){
 const t=v47Trusts[i],p={
  schema:'palaco.citadel.atelier.checkpoint-publication-receipt/1',
  receipt_id:(i===0?'1':'2').repeat(64),
  checkpoint_id:'3'.repeat(64),
  checkpoint_sha256:sha(v47Checkpoint),
  history_sha256:sha(v46History),
  history_sequence:2,history_head_sha256:v45EntryB.entry_sha256,
  publication_digest_sha256:v47Digest,
  custodian_id:t.custodianId,custodian_spki_sha256:t.spkiSha256,
  operator_domain:t.operatorDomain,archive_operator_domain:t.archiveOperatorDomain,
  observed_at:'2026-11-29T09:00:00Z',
  action:'ACKNOWLEDGE_CHECKPOINT_PUBLICATION_EVIDENCE_FOR_REVIEW_ONLY',
  decision:'HOLD',publication:'DENY',release_approved:false,
  remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(V47_DOMAIN),canonical(p)]),key).toString('base64url')});
}
const v47Args=()=>({
 historyBytes:v46History,contexts:v45Contexts,floor:v45Floor,
 attestationPin:v45LatestAttestation,lineagePin:v43LineagePin,
 checkpointPin:latestSuccessionPin,continuityPin:latestContinuityCheckpointPin,
 ledgerPin:latestLedgerPin,now,checkpointBytes:v47Checkpoint,
 checkpointTrust:v46Trust,externalHistoryPin:v46Head,
 publicationDigest:v47Digest,independentPublicationPin:v47Digest,
 receipts:[v47Receipt(0),v47Receipt(1)],trusts:v47Trusts
});
test('v7.47 two signed receipts bind exact original checkpoint and remain HOLD',()=>{
 const r=v47Verify(v47Args());
 assert.equal(r.result,'TWO_SIGNED_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.receipt_count,2);assert.equal(r.checkpoint_sha256,sha(v47Checkpoint));
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.47 missing second receipt and reused receipt identifier denied',()=>{
 const a=v47Args();assert.throws(()=>v47Verify({...a,receipts:a.receipts.slice(0,1)}),
 /Two signed receipts/);
 assert.throws(()=>v47Verify({...a,receipts:[a.receipts[0],v47Receipt(1,{
  receipt_id:'1'.repeat(64)})]}),/replayed/);
 assert.throws(()=>v47Verify({...a,spentReceiptIds:['1'.repeat(64)]}),/replayed/);
});
test('v7.47 rejects conflicting digest, independent publication pin and checkpoint substitution',()=>{
 const a=v47Args();
 assert.throws(()=>v47Verify({...a,receipts:[v47Receipt(0),v47Receipt(1,{
  publication_digest_sha256:'f'.repeat(64)})]}),/Conflicting/);
 assert.throws(()=>v47Verify({...a,independentPublicationPin:'f'.repeat(64)}),
 /independent exact/);
 const substituted=canonical({...JSON.parse(v47Checkpoint),signature:'f'.repeat(86)});
 assert.throws(()=>v47Verify({...a,checkpointBytes:substituted}),/signature/);
});
test('v7.47 rejects altered signature and unauthorized publication rights',()=>{
 const a=v47Args(),modified=JSON.parse(v47Receipt(1));
 modified.payload.receipt_id='e'.repeat(64);
 assert.throws(()=>v47Verify({...a,receipts:[a.receipts[0],canonical(modified)]}),
 /signature/);
 assert.throws(()=>v47Verify({...a,receipts:[a.receipts[0],v47Receipt(1,{
  release_approved:true})]}),/unauthorized/);
});
test('v7.47 rejects shared custodian key, operator and historic witness role',()=>{
 const a=v47Args();
 assert.throws(()=>v47Verify({...a,trusts:[v47Trusts[0],v47Trusts[0]]}),
 /distinct/);
 assert.throws(()=>v47Verify({...a,trusts:[v47Trusts[0],{
  ...v47Trusts[1],operatorDomain:v47Trusts[0].operatorDomain}]}),/distinct/);
 assert.throws(()=>v47Verify({...a,trusts:[{...v47Trusts[0],
  operatorDomain:v44Trust.operatorDomain},v47Trusts[1]]}),/distinct/);
});
test('v7.47 denies noncanonical, stale and pre-checkpoint receipts',()=>{
 const a=v47Args();
 assert.throws(()=>v47Verify({...a,receipts:[a.receipts[0],
  Buffer.concat([a.receipts[1],Buffer.from(' ')])]}),/Noncanonical/);
 assert.throws(()=>v47Verify({...a,receipts:[a.receipts[0],v47Receipt(1,{
  observed_at:'2026-11-20T09:00:00Z'})]}),/Stale|pre-checkpoint/);
});


const {entryFor:v48Entry,entryHash:v48Hash,verifyLedger:v48Verify}=
 require('./github-checkpoint-publication-receipt-continuity.cjs');
const v48First=v47Args();
const v48FirstVerified=v47Verify(v48First);
const v48RowOne=v48Entry(v48FirstVerified,v48First.receipts,1,null);
const v48CheckpointTwo=v46Proof({checkpoint_id:'8'.repeat(64)});
const v48Second={...v47Args(),checkpointBytes:v48CheckpointTwo,
 receipts:[v47Receipt(0,{checkpoint_id:'8'.repeat(64),
 checkpoint_sha256:sha(v48CheckpointTwo),receipt_id:'9'.repeat(64)}),
 v47Receipt(1,{checkpoint_id:'8'.repeat(64),
 checkpoint_sha256:sha(v48CheckpointTwo),receipt_id:'a'.repeat(64)})]};
const v48SecondVerified=v47Verify(v48Second);
const v48RowTwo=v48Entry(v48SecondVerified,v48Second.receipts,2,v48RowOne.entry_sha256);
const v48Document=entries=>canonical({
 schema:'palaco.citadel.atelier.checkpoint-publication-receipt-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v48Floor={sequence:1,head:v48RowOne.entry_sha256};
const v48Check=(rows=[v48RowOne,v48RowTwo],contexts=[v48First,v48Second],
 floor=v48Floor,latest=v46Head,digest=v47Digest,spent=[],spentCheckpoints=[])=>
 v48Verify(v48Document(rows),contexts,floor,latest,digest,now,spent,spentCheckpoints);
test('v7.48 two successive independently signed receipt pairs form HOLD-only ledger',()=>{
 const r=v48Check();
 assert.equal(r.result,'PINNED_PUBLICATION_RECEIPT_HISTORY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.receipt_count,4);
 assert.equal(r.root_activated,false);assert.equal(r.release_approved,false);
});
test('v7.48 rejects replayed receipt IDs, checkpoint and original envelopes',()=>{
 const duplicated=v48Entry(v48FirstVerified,v48First.receipts,2,v48RowOne.entry_sha256);
 assert.throws(()=>v48Check([v48RowOne,duplicated],[v48First,v48First]),/Replayed/);
 assert.throws(()=>v48Check(undefined,undefined,undefined,undefined,undefined,
 ['1'.repeat(64)]),/Replayed/);
 assert.throws(()=>v48Check(undefined,undefined,undefined,undefined,undefined,[],
 [sha(v47Checkpoint)]),/Replayed/);
});
test('v7.48 detects rollback, broken hash linkage and historical split-view',()=>{
 assert.throws(()=>v48Check([v48RowOne],[v48First],
 {sequence:2,head:v48RowTwo.entry_sha256}),/rollback/);
 const broken={...v48RowTwo,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v48Hash(broken);
 assert.throws(()=>v48Check([v48RowOne,broken]),/Broken/);
 assert.throws(()=>v48Check(undefined,undefined,{sequence:1,head:'f'.repeat(64)}),
 /divergent/);
 assert.throws(()=>v48Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.48 rejects conflicting publication pin and tampered original receipt',()=>{
 assert.throws(()=>v48Check(undefined,undefined,undefined,undefined,
 'f'.repeat(64)),/split-view/);
 const mutated=JSON.parse(v48Second.receipts[1]);
 mutated.payload.receipt_id='e'.repeat(64);
 const altered={...v48Second,receipts:[v48Second.receipts[0],canonical(mutated)]};
 const row={...v48RowTwo,receipt_b_sha256:sha(altered.receipts[1]),
 receipt_b_id:'e'.repeat(64)};
 row.entry_sha256=v48Hash(row);
 assert.throws(()=>v48Check([v48RowOne,row],[v48First,altered]),/signature/);
});
test('v7.48 denies missing receipt, authorization bypass and noncanonical history',()=>{
 const missing={...v48Second,receipts:[v48Second.receipts[0]]};
 assert.throws(()=>v48Check(undefined,[v48First,missing]),/Missing exact/);
 const forged=canonical({...JSON.parse(v48Document([v48RowOne,v48RowTwo])),
 release_approved:true});
 assert.throws(()=>v48Verify(forged,[v48First,v48Second],v48Floor,v46Head,
 v47Digest,now),/unauthorized/);
 const trailing=Buffer.concat([v48Document([v48RowOne,v48RowTwo]),Buffer.from(' ')]);
 assert.throws(()=>v48Verify(trailing,[v48First,v48Second],v48Floor,
 v46Head,v47Digest,now),/Noncanonical/);
});


const {verifyReceiptLedgerCheckpoint:v49Verify,DOMAIN:V49_DOMAIN}=
 require('./github-receipt-ledger-checkpoint.cjs');
const v49Ledger=v48Document([v48RowOne,v48RowTwo]);
const v49Pin={sequence:2,head:v48RowTwo.entry_sha256};
const v49Key=crypto.generateKeyPairSync('ed25519');
const v49Trust={
 signerId:'ledger-independent-final-reviewer',
 publicKeyPem:v49Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v49Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'ledger-separate-checkpoint-reviewer',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v49Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.receipt-ledger-checkpoint/1',
 checkpoint_id:'7'.repeat(64),signer_id:v49Trust.signerId,
 ledger_sha256:sha(v49Ledger),ledger_sequence:2,
 ledger_head_sha256:v48RowTwo.entry_sha256,
 ledger_floor_sequence:1,ledger_floor_sha256:v48RowOne.entry_sha256,
 history_sequence:2,history_head_sha256:v45EntryB.entry_sha256,
 publication_digest_sha256:v47Digest,receipt_count:4,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_RECEIPT_LEDGER_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V49_DOMAIN),canonical(p)]),
 v49Key.privateKey).toString('base64url')});
}
const v49Args=()=>({ledgerBytes:v49Ledger,contexts:[v48First,v48Second],
 floor:v48Floor,latestHistoryPin:v46Head,
 latestPublicationDigest:v47Digest,now,
 checkpointBytes:v49Proof(),signerTrust:v49Trust,externalLedgerPin:v49Pin});
test('v7.49 signed exact v7.48 receipt ledger checkpoint remains HOLD-only',()=>{
 const r=v49Verify(v49Args());
 assert.equal(r.result,'PINNED_RECEIPT_LEDGER_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.receipt_count,4);assert.equal(r.ledger_sequence,2);
 assert.equal(r.ledger_sha256,sha(v49Ledger));
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.49 rejects altered ledger bytes and independent floor rollback',()=>{
 const a=v49Args();
 const altered=canonical({...JSON.parse(v49Ledger),release_approved:true});
 assert.throws(()=>v49Verify({...a,ledgerBytes:altered}),/unauthorized/);
 assert.throws(()=>v49Verify({...a,externalLedgerPin:{sequence:1,
 head:v48RowOne.entry_sha256}}),/split-view/);
 assert.throws(()=>v49Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.49 rejects altered signed checkpoint, GO and spent checkpoint ID',()=>{
 const a=v49Args(),mutated=JSON.parse(v49Proof());
 mutated.payload.checkpoint_id='6'.repeat(64);
 assert.throws(()=>v49Verify({...a,checkpointBytes:canonical(mutated)}),/signature/);
 assert.throws(()=>v49Verify({...a,checkpointBytes:v49Proof({release_approved:true})}),
 /HOLD boundary/);
 assert.throws(()=>v49Verify({...a,spentCheckpointIds:['7'.repeat(64)]}),/replay/);
});
test('v7.49 rejects overlapping historic custodian keys and signer pin mutation',()=>{
 const a=v49Args();
 assert.throws(()=>v49Verify({...a,signerTrust:{...v49Trust,
 operatorDomain:v47Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v49Verify({...a,signerTrust:{...v49Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.49 rejects missing original receipts, noncanonical and stale checkpoint',()=>{
 const a=v49Args();
 assert.throws(()=>v49Verify({...a,contexts:[v48First,{
 ...v48Second,receipts:[] }]}),/Missing exact/);
 assert.throws(()=>v49Verify({...a,checkpointBytes:
 Buffer.concat([v49Proof(),Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v49Verify({...a,checkpointBytes:v49Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyLedgerCheckpointWitness:v50Verify,DOMAIN:V50_DOMAIN}=
 require('./github-receipt-ledger-checkpoint-witness.cjs');
const v50Key=crypto.generateKeyPairSync('ed25519');
const v50Trust={
 witnessId:'separate-final-ledger-witness',
 publicKeyPem:v50Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v50Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'ledger-independent-witness-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v50Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.receipt-ledger-checkpoint-witness/1',
 observation_id:'5'.repeat(64),witness_id:v50Trust.witnessId,
 checkpoint_id:'7'.repeat(64),checkpoint_sha256:sha(v49Proof()),
 ledger_sha256:sha(v49Ledger),ledger_sequence:2,
 ledger_head_sha256:v48RowTwo.entry_sha256,
 ledger_floor_sequence:1,ledger_floor_sha256:v48RowOne.entry_sha256,
 history_sequence:2,history_head_sha256:v45EntryB.entry_sha256,
 publication_digest_sha256:v47Digest,receipt_count:4,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_RECEIPT_LEDGER_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V50_DOMAIN),canonical(p)]),
 v50Key.privateKey).toString('base64url')});
}
const v50Args=()=>({...v49Args(),witnessBytes:v50Proof(),
 witnessTrust:v50Trust});
test('v7.50 independent signed checkpoint witness is review-only HOLD/DENY',()=>{
 const r=v50Verify(v50Args());
 assert.equal(r.result,'PINNED_RECEIPT_LEDGER_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v49Proof()));
 assert.equal(r.receipt_count,4);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.50 rejects replayed witness and altered exact checkpoint bytes',()=>{
 const a=v50Args();
 assert.throws(()=>v50Verify({...a,spentObservationIds:['5'.repeat(64)]}),
 /replay/);
 const modified=JSON.parse(a.checkpointBytes);
 modified.payload.checkpoint_id='6'.repeat(64);
 assert.throws(()=>v50Verify({...a,checkpointBytes:canonical(modified)}),
 /signature/);
});
test('v7.50 denies forged witness signature and forged GO permission',()=>{
 const a=v50Args(),modified=JSON.parse(a.witnessBytes);
 modified.payload.observation_id='f'.repeat(64);
 assert.throws(()=>v50Verify({...a,witnessBytes:canonical(modified)}),
 /signature/);
 assert.throws(()=>v50Verify({...a,witnessBytes:v50Proof({
  release_approved:true})}),/forged GO/);
});
test('v7.50 denies witness overlap with checkpoint signer and receipt operator',()=>{
 const a=v50Args();
 assert.throws(()=>v50Verify({...a,witnessTrust:{...v50Trust,
 operatorDomain:v49Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v50Verify({...a,witnessTrust:{...v50Trust,
 operatorDomain:v47Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v50Verify({...a,witnessTrust:{...v50Trust,
 spkiSha256:'a'.repeat(64)}}),/SPKI pin/);
});
test('v7.50 refuses split-view, noncanonical data and stale witness',()=>{
 const a=v50Args();
 assert.throws(()=>v50Verify({...a,witnessBytes:v50Proof({
 ledger_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v50Verify({...a,witnessBytes:Buffer.concat([
 a.witnessBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v50Verify({...a,witnessBytes:v50Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {entryFor:v51Entry,entryHash:v51Hash,verifyContinuity:v51Verify}=
 require('./github-receipt-ledger-witness-continuity.cjs');
const v51Checkpoint=v49Proof({observed_at:'2026-11-29T08:59:56Z'});
const v51WitnessA=v50Proof({checkpoint_sha256:sha(v51Checkpoint),
 observed_at:'2026-11-29T08:59:58Z'});
const v51WitnessB=v50Proof({checkpoint_sha256:sha(v51Checkpoint),
 observation_id:'4'.repeat(64),observed_at:'2026-11-29T09:00:00Z'});
const v51Context=proof=>({...v49Args(),checkpointBytes:v51Checkpoint,
 witnessBytes:proof,witnessTrust:v50Trust});
const v51ContextA=v51Context(v51WitnessA),v51ContextB=v51Context(v51WitnessB);
const v51ValidatedA=v50Verify(v51ContextA),v51ValidatedB=v50Verify(v51ContextB);
const v51RowA=v51Entry(v51ValidatedA,v51WitnessA,v50Trust,1,null);
const v51RowB=v51Entry(v51ValidatedB,v51WitnessB,v50Trust,2,v51RowA.entry_sha256);
const v51Document=entries=>canonical({
 schema:'palaco.citadel.atelier.receipt-ledger-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v51Floor={sequence:1,head:v51RowA.entry_sha256};
const v51Check=(rows=[v51RowA,v51RowB],
 contexts=[v51ContextA,v51ContextB],floor=v51Floor,
 ledgerPin=v49Pin,historyPin=v46Head,digest=v47Digest,spent=[])=>
 v51Verify(v51Document(rows),contexts,floor,ledgerPin,historyPin,digest,now,spent);
test('v7.51 two original Ed25519 witnesses form HOLD-only SHA-256 history',()=>{
 const r=v51Check();
 assert.equal(r.result,'PINNED_RECEIPT_LEDGER_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.observation_count,2);
 assert.equal(r.head,v51RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.51 denies replayed or externally spent observation and changed original envelope',()=>{
 const duplicate=v51Entry(v51ValidatedA,v51WitnessA,v50Trust,2,v51RowA.entry_sha256);
 assert.throws(()=>v51Check([v51RowA,duplicate],[v51ContextA,v51ContextA]),/Replayed/);
 assert.throws(()=>v51Check(undefined,undefined,undefined,undefined,undefined,
 undefined,['4'.repeat(64)]),/Replayed/);
 const modified=JSON.parse(v51WitnessB);
 modified.payload.observation_id='f'.repeat(64);
 const forged=canonical(modified),row={...v51RowB,
 observation_id:'f'.repeat(64),observation_sha256:sha(forged)};
 row.entry_sha256=v51Hash(row);
 assert.throws(()=>v51Check([v51RowA,row],[v51ContextA,v51Context(forged)]),/signature/);
});
test('v7.51 denies external floor rollback and current ledger/history split-view',()=>{
 assert.throws(()=>v51Check([v51RowA],[v51ContextA],
 {sequence:2,head:v51RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v51Check(undefined,undefined,{sequence:1,head:'f'.repeat(64)}),
 /divergent/);
 assert.throws(()=>v51Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v51Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v51Check(undefined,undefined,undefined,undefined,
 undefined,'f'.repeat(64)),/split-view/);
});
test('v7.51 denies silent signer substitution, chronology rollback and broken chain',()=>{
 const swapped={...v51RowB,witness_spki_sha256:'f'.repeat(64)};
 swapped.entry_sha256=v51Hash(swapped);
 assert.throws(()=>v51Check([v51RowA,swapped],[v51ContextA,{
 ...v51ContextB,witnessTrust:{...v50Trust,spkiSha256:'f'.repeat(64)}
 }]),/key substitution/);
 const earlier=v50Proof({checkpoint_sha256:sha(v51Checkpoint),
 observation_id:'4'.repeat(64),observed_at:'2026-11-29T08:59:57Z'});
 const earlyVerified=v50Verify(v51Context(earlier));
 const early=v51Entry(earlyVerified,earlier,v50Trust,2,v51RowA.entry_sha256);
 assert.throws(()=>v51Check([v51RowA,early],[v51ContextA,v51Context(earlier)]),
 /chronology/);
 const broken={...v51RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v51Hash(broken);
 assert.throws(()=>v51Check([v51RowA,broken]),/Broken/);
});
test('v7.51 denies altered upstream receipts, forged GO and noncanonical history',()=>{
 const tampered={...v51ContextB,ledgerBytes:canonical({
 ...JSON.parse(v49Ledger),release_approved:true})};
 assert.throws(()=>v51Check(undefined,[v51ContextA,tampered]),/fork|rollback|unauthorized/);
 const forged=canonical({...JSON.parse(v51Document([v51RowA,v51RowB])),
 release_approved:true});
 assert.throws(()=>v51Verify(forged,[v51ContextA,v51ContextB],v51Floor,
 v49Pin,v46Head,v47Digest,now),/unauthorized/);
 const noncanonical=Buffer.concat([v51Document([v51RowA,v51RowB]),Buffer.from(' ')]);
 assert.throws(()=>v51Verify(noncanonical,[v51ContextA,v51ContextB],
 v51Floor,v49Pin,v46Head,v47Digest,now),/Noncanonical/);
});


const {verifyContinuityCheckpoint:v52Verify,DOMAIN:V52_DOMAIN}=
 require('./github-ledger-witness-continuity-checkpoint.cjs');
const v52History=v51Document([v51RowA,v51RowB]);
const v52Latest={sequence:2,head:v51RowB.entry_sha256};
const v52Key=crypto.generateKeyPairSync('ed25519');
const v52Trust={
 signerId:'independent-continuity-checkpoint-reviewer',
 publicKeyPem:v52Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v52Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'ledger-separate-continuity-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v52Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.ledger-witness-continuity-checkpoint/1',
 checkpoint_id:'2'.repeat(64),signer_id:v52Trust.signerId,
 continuity_sha256:sha(v52History),continuity_sequence:2,
 continuity_head_sha256:v51RowB.entry_sha256,
 continuity_floor_sequence:1,continuity_floor_sha256:v51RowA.entry_sha256,
 ledger_sequence:v49Pin.sequence,ledger_head_sha256:v49Pin.head,
 history_sequence:v46Head.sequence,history_head_sha256:v46Head.head,
 publication_digest_sha256:v47Digest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_LEDGER_WITNESS_CONTINUITY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V52_DOMAIN),canonical(p)]),
 v52Key.privateKey).toString('base64url')});
}
const v52Args=()=>({
 continuityBytes:v52History,contexts:[v51ContextA,v51ContextB],
 floor:v51Floor,latestLedgerPin:v49Pin,latestHistoryPin:v46Head,
 latestPublicationDigest:v47Digest,now,checkpointBytes:v52Proof(),
 checkpointTrust:v52Trust,externalContinuityPin:v52Latest});
test('v7.52 signed checkpoint verifies exact original ledger-witness history under HOLD',()=>{
 const r=v52Verify(v52Args());
 assert.equal(r.result,'PINNED_LEDGER_WITNESS_CONTINUITY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.continuity_sha256,sha(v52History));
 assert.equal(r.continuity_head_sha256,v51RowB.entry_sha256);
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.52 detects altered original witness history and independent rollback pins',()=>{
 const a=v52Args(),altered=canonical({...JSON.parse(v52History),release_approved:true});
 assert.throws(()=>v52Verify({...a,continuityBytes:altered}),/unauthorized/);
 assert.throws(()=>v52Verify({...a,externalContinuityPin:{
  sequence:1,head:v51RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v52Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.52 detects forged Ed25519 signature, GO and spent checkpoint replay',()=>{
 const a=v52Args(),mutated=JSON.parse(a.checkpointBytes);
 mutated.payload.checkpoint_id='6'.repeat(64);
 assert.throws(()=>v52Verify({...a,checkpointBytes:canonical(mutated)}),/signature/);
 assert.throws(()=>v52Verify({...a,checkpointBytes:v52Proof({
  release_approved:true})}),/HOLD boundary/);
 assert.throws(()=>v52Verify({...a,spentCheckpointIds:['2'.repeat(64)]}),/replay/);
});
test('v7.52 denies historical signer overlap and mutated signer SPKI pin',()=>{
 const a=v52Args();
 assert.throws(()=>v52Verify({...a,checkpointTrust:{...v52Trust,
  operatorDomain:v50Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v52Verify({...a,checkpointTrust:{...v52Trust,
  operatorDomain:v47Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v52Verify({...a,checkpointTrust:{...v52Trust,
  spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.52 denies missing original witness, noncanonical and stale checkpoint',()=>{
 const a=v52Args();
 assert.throws(()=>v52Verify({...a,contexts:[v51ContextA,{
  ...v51ContextB,witnessBytes:Buffer.from('') }]}),/Missing original/);
 assert.throws(()=>v52Verify({...a,checkpointBytes:Buffer.concat([
  a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v52Verify({...a,checkpointBytes:v52Proof({
  observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyPublicationReceipts:v53Verify,DOMAIN:V53_DOMAIN}=
 require('./github-ledger-witness-checkpoint-publication-receipts.cjs');
const v53Keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
const v53Trusts=v53Keys.map((key,i)=>({
 custodianId:'ledger-checkpoint-archive-'+(i+1),
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'ledger-checkpoint-independent-archive-'+(i+1),
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'}));
const v53PublicationDigest='b'.repeat(64);
function v53Receipt(i,patch={}){
 const t=v53Trusts[i],p={
  schema:'palaco.citadel.atelier.ledger-witness-checkpoint-publication-receipt/1',
  receipt_id:(i===0?'8':'9').repeat(64),
  checkpoint_id:'2'.repeat(64),checkpoint_sha256:sha(v52Proof()),
  continuity_sha256:sha(v52History),continuity_sequence:2,
  continuity_head_sha256:v51RowB.entry_sha256,
  continuity_floor_sequence:1,continuity_floor_sha256:v51RowA.entry_sha256,
  ledger_sequence:v49Pin.sequence,ledger_head_sha256:v49Pin.head,
  publication_digest_sha256:v53PublicationDigest,
  custodian_id:t.custodianId,custodian_spki_sha256:t.spkiSha256,
  operator_domain:t.operatorDomain,archive_operator_domain:t.archiveOperatorDomain,
  observed_at:'2026-11-29T09:00:00Z',
  action:'ACKNOWLEDGE_PINNED_CHECKPOINT_PUBLICATION_FOR_REVIEW_ONLY',
  decision:'HOLD',publication:'DENY',release_approved:false,
  remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(V53_DOMAIN),canonical(p)]),
  v53Keys[i].privateKey).toString('base64url')});
}
const v53Args=()=>({...v52Args(),
 publicationDigest:v53PublicationDigest,
 independentPublicationPin:v53PublicationDigest,
 receipts:[v53Receipt(0),v53Receipt(1)],trusts:v53Trusts});
test('v7.53 two separate Ed25519 receipts bind exact v7.52 checkpoint with HOLD/DENY',()=>{
 const r=v53Verify(v53Args());
 assert.equal(r.result,'TWO_SIGNED_LEDGER_WITNESS_CHECKPOINT_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.receipt_count,2);assert.equal(r.checkpoint_sha256,sha(v52Proof()));
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.53 missing second receipt, replay and externally spent IDs fail closed',()=>{
 const a=v53Args();
 assert.throws(()=>v53Verify({...a,receipts:a.receipts.slice(0,1)}),/Two receipts/);
 assert.throws(()=>v53Verify({...a,receipts:[a.receipts[0],v53Receipt(1,{
  receipt_id:'8'.repeat(64)})]}),/replay/);
 assert.throws(()=>v53Verify({...a,spentReceiptIds:['9'.repeat(64)]}),/replay/);
});
test('v7.53 rejects inconsistent digest, missing independent pin and altered checkpoint',()=>{
 const a=v53Args();
 assert.throws(()=>v53Verify({...a,receipts:[a.receipts[0],v53Receipt(1,{
  publication_digest_sha256:'f'.repeat(64)})]}),/conflicting anchor/);
 assert.throws(()=>v53Verify({...a,independentPublicationPin:'f'.repeat(64)}),
 /independent exact/);
 const changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v53Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
});
test('v7.53 detects forged signature, forged GO and altered receipt encoding',()=>{
 const a=v53Args(),modified=JSON.parse(a.receipts[1]);
 modified.payload.receipt_id='e'.repeat(64);
 assert.throws(()=>v53Verify({...a,receipts:[a.receipts[0],canonical(modified)]}),
 /signature/);
 assert.throws(()=>v53Verify({...a,receipts:[a.receipts[0],v53Receipt(1,{
  release_approved:true})]}),/unauthorized GO/);
 assert.throws(()=>v53Verify({...a,receipts:[a.receipts[0],
  Buffer.concat([a.receipts[1],Buffer.from(' ')])]}),/Noncanonical/);
});
test('v7.53 denies overlapping custodians, reused historical operator and stale receipts',()=>{
 const a=v53Args();
 assert.throws(()=>v53Verify({...a,trusts:[v53Trusts[0],v53Trusts[0]]}),
 /independence/);
 assert.throws(()=>v53Verify({...a,trusts:[v53Trusts[0],{
  ...v53Trusts[1],operatorDomain:v52Trust.operatorDomain}]}),/independence/);
 assert.throws(()=>v53Verify({...a,receipts:[a.receipts[0],v53Receipt(1,{
  observed_at:'2026-11-20T09:00:00Z'})]}),/Stale/);
});


const {entryFor:v54Entry,entryHash:v54Hash,verifyLedger:v54Verify}=
 require('./github-ledger-witness-publication-receipt-continuity.cjs');
const v54First=v53Args();
const v54FirstVerified=v53Verify(v54First);
const v54RowA=v54Entry(v54FirstVerified,v54First.receipts,1,null);
const v54CheckpointB=v52Proof({checkpoint_id:'3'.repeat(64)});
const v54Second={...v53Args(),checkpointBytes:v54CheckpointB,
 receipts:[v53Receipt(0,{checkpoint_id:'3'.repeat(64),
 checkpoint_sha256:sha(v54CheckpointB),receipt_id:'a'.repeat(64)}),
 v53Receipt(1,{checkpoint_id:'3'.repeat(64),
 checkpoint_sha256:sha(v54CheckpointB),receipt_id:'c'.repeat(64)})]};
const v54SecondVerified=v53Verify(v54Second);
const v54RowB=v54Entry(v54SecondVerified,v54Second.receipts,2,v54RowA.entry_sha256);
const v54Document=entries=>canonical({
 schema:'palaco.citadel.atelier.ledger-witness-publication-receipt-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v54Floor={sequence:1,head:v54RowA.entry_sha256};
const v54Check=(rows=[v54RowA,v54RowB],contexts=[v54First,v54Second],
 floor=v54Floor,continuityPin=v52Latest,ledgerPin=v49Pin,
 publicationDigest=v53PublicationDigest,spent=[],spentCheckpoints=[])=>
 v54Verify(v54Document(rows),contexts,floor,continuityPin,ledgerPin,
 publicationDigest,now,spent,spentCheckpoints);
test('v7.54 two original double-signed publication epochs form HOLD-only hash chain',()=>{
 const r=v54Check();
 assert.equal(r.result,'PINNED_WITNESS_PUBLICATION_RECEIPT_HISTORY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.receipt_count,4);
 assert.equal(r.head,v54RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.54 rejects duplicate receipt, spent ID and reused checkpoint envelope',()=>{
 const duplicate=v54Entry(v54FirstVerified,v54First.receipts,2,v54RowA.entry_sha256);
 assert.throws(()=>v54Check([v54RowA,duplicate],[v54First,v54First]),/Replayed/);
 assert.throws(()=>v54Check(undefined,undefined,undefined,undefined,
 undefined,undefined,['8'.repeat(64)]),/Replayed/);
 assert.throws(()=>v54Check(undefined,undefined,undefined,undefined,
 undefined,undefined,[],[sha(v52Proof())]),/Replayed/);
});
test('v7.54 rejects continuity floor rollback, broken SHA linkage and split-view',()=>{
 assert.throws(()=>v54Check([v54RowA],[v54First],
 {sequence:2,head:v54RowB.entry_sha256}),/rollback/);
 const broken={...v54RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v54Hash(broken);
 assert.throws(()=>v54Check([v54RowA,broken]),/Broken/);
 assert.throws(()=>v54Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v54Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v54Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.54 refuses altered signed receipt, digest conflict and forged authorization',()=>{
 const mutated=JSON.parse(v54Second.receipts[1]);
 mutated.payload.receipt_id='e'.repeat(64);
 const forged=canonical(mutated),modified={...v54Second,
 receipts:[v54Second.receipts[0],forged]};
 const changed={...v54RowB,receipt_b_id:'e'.repeat(64),
 receipt_b_sha256:sha(forged)};
 changed.entry_sha256=v54Hash(changed);
 assert.throws(()=>v54Check([v54RowA,changed],[v54First,modified]),/signature/);
 assert.throws(()=>v54Check(undefined,undefined,undefined,undefined,
 undefined,'f'.repeat(64)),/split-view/);
 const unauthorized=canonical({...JSON.parse(v54Document([v54RowA,v54RowB])),
 release_approved:true});
 assert.throws(()=>v54Verify(unauthorized,[v54First,v54Second],v54Floor,
 v52Latest,v49Pin,v53PublicationDigest,now),/unauthorized/);
});
test('v7.54 refuses missing original receipts, fork and noncanonical history',()=>{
 const missing={...v54Second,receipts:[v54Second.receipts[0]]};
 assert.throws(()=>v54Check(undefined,[v54First,missing]),/Missing original/);
 const forked={...v54Second,continuityBytes:canonical({
 ...JSON.parse(v52History),entries:[v51RowA]})};
 assert.throws(()=>v54Check(undefined,[v54First,forked]),/fork|rollback/);
 const noncanonical=Buffer.concat([v54Document([v54RowA,v54RowB]),Buffer.from(' ')]);
 assert.throws(()=>v54Verify(noncanonical,[v54First,v54Second],v54Floor,
 v52Latest,v49Pin,v53PublicationDigest,now),/Noncanonical/);
});


const {verifyReceiptContinuityCheckpoint:v55Verify,DOMAIN:V55_DOMAIN}=
 require('./github-witness-publication-receipt-continuity-checkpoint.cjs');
const v55History=v54Document([v54RowA,v54RowB]);
const v55Head={sequence:2,head:v54RowB.entry_sha256};
const v55Key=crypto.generateKeyPairSync('ed25519');
const v55Trust={
 signerId:'independent-receipt-history-reviewer',
 publicKeyPem:v55Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v55Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'independent-receipt-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v55Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.witness-publication-receipt-continuity-checkpoint/1',
 checkpoint_id:'d'.repeat(64),signer_id:v55Trust.signerId,
 receipt_history_sha256:sha(v55History),receipt_history_sequence:2,
 receipt_history_head_sha256:v54RowB.entry_sha256,
 receipt_history_floor_sequence:1,receipt_history_floor_sha256:v54RowA.entry_sha256,
 continuity_sequence:v52Latest.sequence,continuity_head_sha256:v52Latest.head,
 ledger_sequence:v49Pin.sequence,ledger_head_sha256:v49Pin.head,
 publication_digest_sha256:v53PublicationDigest,receipt_count:4,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_WITNESS_PUBLICATION_RECEIPTS_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V55_DOMAIN),canonical(p)]),
 v55Key.privateKey).toString('base64url')});
}
const v55Args=()=>({receiptHistoryBytes:v55History,
 contexts:[v54First,v54Second],floor:v54Floor,
 latestContinuityPin:v52Latest,latestLedgerPin:v49Pin,
 latestPublicationDigest:v53PublicationDigest,now,
 checkpointBytes:v55Proof(),checkpointTrust:v55Trust,
 externalReceiptHistoryPin:v55Head});
test('v7.55 signed receipt history checkpoint is HOLD/DENY with exact original binding',()=>{
 const r=v55Verify(v55Args());
 assert.equal(r.result,'PINNED_WITNESS_PUBLICATION_RECEIPT_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.receipt_history_sha256,sha(v55History));
 assert.equal(r.receipt_history_head_sha256,v54RowB.entry_sha256);
 assert.equal(r.receipt_count,4);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.55 detects changed original receipt history and independent external rollback',()=>{
 const a=v55Args();
 const altered=canonical({...JSON.parse(v55History),release_approved:true});
 assert.throws(()=>v55Verify({...a,receiptHistoryBytes:altered}),/unauthorized/);
 assert.throws(()=>v55Verify({...a,externalReceiptHistoryPin:{
 sequence:1,head:v54RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v55Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.55 rejects tampered Ed25519 signature, GO request and replayed checkpoint',()=>{
 const a=v55Args(),altered=JSON.parse(a.checkpointBytes);
 altered.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v55Verify({...a,checkpointBytes:canonical(altered)}),/signature/);
 assert.throws(()=>v55Verify({...a,checkpointBytes:v55Proof({
 release_approved:true})}),/HOLD boundary/);
 assert.throws(()=>v55Verify({...a,spentCheckpointIds:['d'.repeat(64)]}),/replay/);
});
test('v7.55 rejects historic witness/custodian overlap and wrong signer SPKI',()=>{
 const a=v55Args();
 assert.throws(()=>v55Verify({...a,checkpointTrust:{...v55Trust,
 operatorDomain:v52Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v55Verify({...a,checkpointTrust:{...v55Trust,
 operatorDomain:v53Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v55Verify({...a,checkpointTrust:{...v55Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.55 denies missing original receipt, noncanonical and stale checkpoint',()=>{
 const a=v55Args();
 assert.throws(()=>v55Verify({...a,contexts:[v54First,{
 ...v54Second,receipts:[v54Second.receipts[0]]}]}),/Missing original/);
 assert.throws(()=>v55Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v55Verify({...a,checkpointBytes:v55Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyReceiptContinuityCheckpointWitness:v56Verify,DOMAIN:V56_DOMAIN}=
 require('./github-receipt-continuity-checkpoint-witness.cjs');
const v56Key=crypto.generateKeyPairSync('ed25519');
const v56Trust={
 witnessId:'separate-receipt-checkpoint-witness',
 publicKeyPem:v56Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v56Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-receipt-checkpoint-witness-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v56Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.receipt-continuity-checkpoint-witness/1',
 observation_id:'4'.repeat(64),witness_id:v56Trust.witnessId,
 checkpoint_id:'d'.repeat(64),checkpoint_sha256:sha(v55Proof()),
 receipt_history_sha256:sha(v55History),receipt_history_sequence:2,
 receipt_history_head_sha256:v54RowB.entry_sha256,
 receipt_history_floor_sequence:1,receipt_history_floor_sha256:v54RowA.entry_sha256,
 continuity_sequence:v52Latest.sequence,continuity_head_sha256:v52Latest.head,
 ledger_sequence:v49Pin.sequence,ledger_head_sha256:v49Pin.head,
 publication_digest_sha256:v53PublicationDigest,receipt_count:4,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_RECEIPT_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V56_DOMAIN),canonical(p)]),
 v56Key.privateKey).toString('base64url')});
}
const v56Args=()=>({...v55Args(),witnessBytes:v56Proof(),witnessTrust:v56Trust});
test('v7.56 separately signed checkpoint witness preserves HOLD and exact source hash',()=>{
 const r=v56Verify(v56Args());
 assert.equal(r.result,'PINNED_RECEIPT_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v55Proof()));
 assert.equal(r.receipt_history_sha256,sha(v55History));
 assert.equal(r.receipt_count,4);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.56 rejects altered original checkpoint and externally replayed observation',()=>{
 const a=v56Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v56Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v56Verify({...a,spentObservationIds:['4'.repeat(64)]}),/replay/);
});
test('v7.56 refuses altered witness signature and forged GO permission',()=>{
 const a=v56Args(),changed=JSON.parse(a.witnessBytes);
 changed.payload.observation_id='f'.repeat(64);
 assert.throws(()=>v56Verify({...a,witnessBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v56Verify({...a,witnessBytes:v56Proof({
 release_approved:true})}),/forged GO/);
});
test('v7.56 refuses historical signer overlap and incorrect Ed25519 SPKI pin',()=>{
 const a=v56Args();
 assert.throws(()=>v56Verify({...a,witnessTrust:{...v56Trust,
 operatorDomain:v55Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v56Verify({...a,witnessTrust:{...v56Trust,
 operatorDomain:v53Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v56Verify({...a,witnessTrust:{...v56Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.56 refuses split-view, noncanonical and stale or pre-checkpoint witness',()=>{
 const a=v56Args();
 assert.throws(()=>v56Verify({...a,witnessBytes:v56Proof({
 receipt_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v56Verify({...a,witnessBytes:Buffer.concat([
 a.witnessBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v56Verify({...a,witnessBytes:v56Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {entryFor:v57Entry,entryHash:v57Hash,verifyContinuity:v57Verify}=
 require('./github-receipt-checkpoint-witness-continuity.cjs');
const v57WitnessA=v56Proof();
const v57WitnessB=v56Proof({observation_id:'6'.repeat(64)});
const v57Context=proof=>({...v55Args(),witnessBytes:proof,witnessTrust:v56Trust});
const v57ContextA=v57Context(v57WitnessA),v57ContextB=v57Context(v57WitnessB);
const v57CheckedA=v56Verify(v57ContextA),v57CheckedB=v56Verify(v57ContextB);
const v57RowA=v57Entry(v57CheckedA,v57WitnessA,v56Trust,1,null);
const v57RowB=v57Entry(v57CheckedB,v57WitnessB,v56Trust,2,v57RowA.entry_sha256);
const v57Document=entries=>canonical({
 schema:'palaco.citadel.atelier.receipt-checkpoint-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v57Floor={sequence:1,head:v57RowA.entry_sha256};
const v57VerifyFixtures=(rows=[v57RowA,v57RowB],
 contexts=[v57ContextA,v57ContextB],floor=v57Floor,
 receiptPin=v55Head,continuityPin=v52Latest,ledgerPin=v49Pin,
 publicationDigest=v53PublicationDigest,spent=[])=>
 v57Verify(v57Document(rows),contexts,floor,receiptPin,continuityPin,
 ledgerPin,publicationDigest,now,spent);
test('v7.57 two original signed checkpoint witnesses form HOLD-only SHA-256 chain',()=>{
 const r=v57VerifyFixtures();
 assert.equal(r.result,'PINNED_RECEIPT_CHECKPOINT_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.observation_count,2);
 assert.equal(r.head,v57RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.57 denies repeated or externally spent observation and tampered original Ed25519',()=>{
 const duplicate=v57Entry(v57CheckedA,v57WitnessA,v56Trust,2,v57RowA.entry_sha256);
 assert.throws(()=>v57VerifyFixtures([v57RowA,duplicate],
 [v57ContextA,v57ContextA]),/Replayed/);
 assert.throws(()=>v57VerifyFixtures(undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,['6'.repeat(64)]),/Replayed/);
 const modified=JSON.parse(v57WitnessB);
 modified.payload.observation_id='f'.repeat(64);
 const forged=canonical(modified),row={...v57RowB,
 observation_id:'f'.repeat(64),observation_sha256:sha(forged)};
 row.entry_sha256=v57Hash(row);
 assert.throws(()=>v57VerifyFixtures([v57RowA,row],
 [v57ContextA,v57Context(forged)]),/signature/);
});
test('v7.57 denies independent floor rollback and current receipt or witness split-view',()=>{
 assert.throws(()=>v57VerifyFixtures([v57RowA],[v57ContextA],
 {sequence:2,head:v57RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v57VerifyFixtures(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v57VerifyFixtures(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v57VerifyFixtures(undefined,undefined,undefined,
 undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v57VerifyFixtures(undefined,undefined,undefined,
 undefined,undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.57 rejects changed signer fingerprint, broken hash linkage and forged authority',()=>{
 const swapped={...v57RowB,witness_spki_sha256:'f'.repeat(64)};
 swapped.entry_sha256=v57Hash(swapped);
 assert.throws(()=>v57VerifyFixtures([v57RowA,swapped],
 [v57ContextA,{...v57ContextB,witnessTrust:{
 ...v56Trust,spkiSha256:'f'.repeat(64)}}]),/key substitution/);
 const broken={...v57RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v57Hash(broken);
 assert.throws(()=>v57VerifyFixtures([v57RowA,broken]),/Broken/);
 const forged=canonical({...JSON.parse(v57Document([v57RowA,v57RowB])),
 release_approved:true});
 assert.throws(()=>v57Verify(forged,[v57ContextA,v57ContextB],
 v57Floor,v55Head,v52Latest,v49Pin,v53PublicationDigest,now),/unauthorized/);
});
test('v7.57 refuses altered upstream receipt history and noncanonical history',()=>{
 const tampered={...v57ContextB,receiptHistoryBytes:canonical({
 ...JSON.parse(v55History),release_approved:true})};
 assert.throws(()=>v57VerifyFixtures(undefined,[v57ContextA,tampered]),
 /Missing original|fork|rollback|unauthorized/);
 const invalid=Buffer.concat([v57Document([v57RowA,v57RowB]),Buffer.from(' ')]);
 assert.throws(()=>v57Verify(invalid,[v57ContextA,v57ContextB],v57Floor,
 v55Head,v52Latest,v49Pin,v53PublicationDigest,now),/Noncanonical/);
});


const {verifyWitnessContinuityCheckpoint:v58Verify,DOMAIN:V58_DOMAIN}=
 require('./github-receipt-checkpoint-witness-continuity-checkpoint.cjs');
const v58History=v57Document([v57RowA,v57RowB]);
const v58Head={sequence:2,head:v57RowB.entry_sha256};
const v58Key=crypto.generateKeyPairSync('ed25519');
const v58Trust={
 signerId:'independent-receipt-witness-history-checkpoint-reviewer',
 publicKeyPem:v58Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v58Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-receipt-witness-history-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v58Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.receipt-checkpoint-witness-continuity-checkpoint/1',
 checkpoint_id:'1'.repeat(64),signer_id:v58Trust.signerId,
 witness_history_sha256:sha(v58History),witness_history_sequence:2,
 witness_history_head_sha256:v57RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v57RowA.entry_sha256,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 continuity_sequence:v52Latest.sequence,continuity_head_sha256:v52Latest.head,
 ledger_sequence:v49Pin.sequence,ledger_head_sha256:v49Pin.head,
 publication_digest_sha256:v53PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_RECEIPT_CHECKPOINT_WITNESS_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V58_DOMAIN),canonical(p)]),
 v58Key.privateKey).toString('base64url')});
}
const v58Args=()=>({witnessHistoryBytes:v58History,
 contexts:[v57ContextA,v57ContextB],floor:v57Floor,
 latestReceiptPin:v55Head,latestContinuityPin:v52Latest,latestLedgerPin:v49Pin,
 latestPublicationDigest:v53PublicationDigest,now,
 checkpointBytes:v58Proof(),checkpointTrust:v58Trust,
 externalWitnessHistoryPin:v58Head});
test('v7.58 original signed witness continuity checkpoint verifies exactly and remains HOLD',()=>{
 const r=v58Verify(v58Args());
 assert.equal(r.result,'PINNED_RECEIPT_CHECKPOINT_WITNESS_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.witness_history_sha256,sha(v58History));
 assert.equal(r.witness_history_head_sha256,v57RowB.entry_sha256);
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.58 denies changed original witness history and externally pinned rollback',()=>{
 const a=v58Args();
 const altered=canonical({...JSON.parse(v58History),release_approved:true});
 assert.throws(()=>v58Verify({...a,witnessHistoryBytes:altered}),/unauthorized/);
 assert.throws(()=>v58Verify({...a,externalWitnessHistoryPin:{
 sequence:1,head:v57RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v58Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.58 rejects modified Ed25519 signature, forged GO and spent checkpoint ID',()=>{
 const a=v58Args(),altered=JSON.parse(a.checkpointBytes);
 altered.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v58Verify({...a,checkpointBytes:canonical(altered)}),/signature/);
 assert.throws(()=>v58Verify({...a,checkpointBytes:v58Proof({
 release_approved:true})}),/HOLD boundary/);
 assert.throws(()=>v58Verify({...a,spentCheckpointIds:['1'.repeat(64)]}),/replay/);
});
test('v7.58 denies reused historical signer key/domain and wrong signer SPKI pin',()=>{
 const a=v58Args();
 assert.throws(()=>v58Verify({...a,checkpointTrust:{...v58Trust,
 operatorDomain:v56Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v58Verify({...a,checkpointTrust:{...v58Trust,
 operatorDomain:v53Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v58Verify({...a,checkpointTrust:{...v58Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.58 denies missing original witness, noncanonical and stale checkpoint',()=>{
 const a=v58Args();
 assert.throws(()=>v58Verify({...a,contexts:[v57ContextA,{
 ...v57ContextB,witnessBytes:Buffer.from('') }]}),/Missing original/);
 assert.throws(()=>v58Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v58Verify({...a,checkpointBytes:v58Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyPublicationReceipts:v59Verify,DOMAIN:V59_DOMAIN}=
 require('./github-receipt-witness-history-checkpoint-publication-receipts.cjs');
const v59Keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
const v59Trusts=v59Keys.map((key,i)=>({
 custodianId:'receipt-witness-history-archive-'+(i+1),
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'receipt-witness-independent-archive-'+(i+1),
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'}));
const v59PublicationDigest='c'.repeat(64);
function v59Receipt(i,patch={}){
 const t=v59Trusts[i],p={
  schema:'palaco.citadel.atelier.receipt-witness-history-checkpoint-publication/1',
  receipt_id:(i===0?'8':'9').repeat(64),
  checkpoint_id:'1'.repeat(64),checkpoint_sha256:sha(v58Proof()),
  witness_history_sha256:sha(v58History),witness_history_sequence:2,
  witness_history_head_sha256:v57RowB.entry_sha256,
  witness_history_floor_sequence:1,witness_history_floor_sha256:v57RowA.entry_sha256,
  receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
  publication_digest_sha256:v59PublicationDigest,
  custodian_id:t.custodianId,custodian_spki_sha256:t.spkiSha256,
  operator_domain:t.operatorDomain,archive_operator_domain:t.archiveOperatorDomain,
  observed_at:'2026-11-29T09:00:00Z',
  action:'ACKNOWLEDGE_PINNED_WITNESS_HISTORY_CHECKPOINT_FOR_REVIEW_ONLY',
  decision:'HOLD',publication:'DENY',release_approved:false,
  remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(V59_DOMAIN),canonical(p)]),
  v59Keys[i].privateKey).toString('base64url')});
}
const v59Args=()=>({...v58Args(),publicationDigest:v59PublicationDigest,
 independentPublicationPin:v59PublicationDigest,
 receipts:[v59Receipt(0),v59Receipt(1)],trusts:v59Trusts});
test('v7.59 two separate Ed25519 receipts bind exact v7.58 checkpoint under HOLD',()=>{
 const r=v59Verify(v59Args());
 assert.equal(r.result,'TWO_SIGNED_RECEIPT_WITNESS_HISTORY_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.receipt_count,2);assert.equal(r.checkpoint_sha256,sha(v58Proof()));
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.59 refuses missing or replayed receipt and externally spent receipt ID',()=>{
 const a=v59Args();
 assert.throws(()=>v59Verify({...a,receipts:a.receipts.slice(0,1)}),/Two signed receipts/);
 assert.throws(()=>v59Verify({...a,receipts:[a.receipts[0],v59Receipt(1,{
  receipt_id:'8'.repeat(64)})]}),/replay/);
 assert.throws(()=>v59Verify({...a,spentReceiptIds:['9'.repeat(64)]}),/replay/);
});
test('v7.59 denies conflicting digest, independent publication pin and checkpoint forgery',()=>{
 const a=v59Args();
 assert.throws(()=>v59Verify({...a,receipts:[a.receipts[0],v59Receipt(1,{
  publication_digest_sha256:'f'.repeat(64)})]}),/conflicting exact/);
 assert.throws(()=>v59Verify({...a,independentPublicationPin:'f'.repeat(64)}),
 /independent exact/);
 const modified=JSON.parse(a.checkpointBytes);
 modified.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v59Verify({...a,checkpointBytes:canonical(modified)}),/signature/);
});
test('v7.59 refuses forged receipt signature, GO authority and noncanonical bytes',()=>{
 const a=v59Args(),modified=JSON.parse(a.receipts[1]);
 modified.payload.receipt_id='e'.repeat(64);
 assert.throws(()=>v59Verify({...a,receipts:[a.receipts[0],canonical(modified)]}),
 /signature/);
 assert.throws(()=>v59Verify({...a,receipts:[a.receipts[0],v59Receipt(1,{
  release_approved:true})]}),/unauthorized GO/);
 assert.throws(()=>v59Verify({...a,receipts:[a.receipts[0],
  Buffer.concat([a.receipts[1],Buffer.from(' ')])]}),/Noncanonical/);
});
test('v7.59 denies custodian overlap, previous operator role and stale receipt',()=>{
 const a=v59Args();
 assert.throws(()=>v59Verify({...a,trusts:[v59Trusts[0],v59Trusts[0]]}),
 /independence/);
 assert.throws(()=>v59Verify({...a,trusts:[v59Trusts[0],{
  ...v59Trusts[1],operatorDomain:v58Trust.operatorDomain}]}),/independence/);
 assert.throws(()=>v59Verify({...a,receipts:[a.receipts[0],v59Receipt(1,{
  observed_at:'2026-11-20T09:00:00Z'})]}),/Stale/);
});


const {entryFor:v60Entry,entryHash:v60Hash,verifyLedger:v60Verify}=
 require('./github-receipt-witness-publication-continuity.cjs');
const v60First=v59Args();
const v60FirstVerified=v59Verify(v60First);
const v60RowA=v60Entry(v60FirstVerified,v60First.receipts,1,null);
const v60CheckpointB=v58Proof({checkpoint_id:'3'.repeat(64)});
const v60Second={...v59Args(),checkpointBytes:v60CheckpointB,
 receipts:[v59Receipt(0,{checkpoint_id:'3'.repeat(64),
 checkpoint_sha256:sha(v60CheckpointB),receipt_id:'a'.repeat(64)}),
 v59Receipt(1,{checkpoint_id:'3'.repeat(64),
 checkpoint_sha256:sha(v60CheckpointB),receipt_id:'b'.repeat(64)})]};
const v60SecondVerified=v59Verify(v60Second);
const v60RowB=v60Entry(v60SecondVerified,v60Second.receipts,2,v60RowA.entry_sha256);
const v60Document=entries=>canonical({
 schema:'palaco.citadel.atelier.receipt-witness-publication-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v60Floor={sequence:1,head:v60RowA.entry_sha256};
const v60Check=(rows=[v60RowA,v60RowB],contexts=[v60First,v60Second],
 floor=v60Floor,witnessPin=v58Head,receiptPin=v55Head,
 digest=v59PublicationDigest,spent=[],spentCheckpoints=[])=>
 v60Verify(v60Document(rows),contexts,floor,witnessPin,receiptPin,
 digest,now,spent,spentCheckpoints);
test('v7.60 two original dual-signed receipt pairs form HOLD-only SHA-256 chain',()=>{
 const r=v60Check();
 assert.equal(r.result,'PINNED_RECEIPT_WITNESS_PUBLICATION_HISTORY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.receipt_count,4);
 assert.equal(r.head,v60RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.60 rejects duplicate receipts, spent ID and reused checkpoint bytes',()=>{
 const duplicate=v60Entry(v60FirstVerified,v60First.receipts,2,v60RowA.entry_sha256);
 assert.throws(()=>v60Check([v60RowA,duplicate],[v60First,v60First]),/Replayed/);
 assert.throws(()=>v60Check(undefined,undefined,undefined,undefined,
 undefined,undefined,['8'.repeat(64)]),/Replayed/);
 assert.throws(()=>v60Check(undefined,undefined,undefined,undefined,
 undefined,undefined,[],[sha(v58Proof())]),/Replayed/);
});
test('v7.60 rejects historical rollback, broken predecessor and latest split-view',()=>{
 assert.throws(()=>v60Check([v60RowA],[v60First],
 {sequence:2,head:v60RowB.entry_sha256}),/rollback/);
 const broken={...v60RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v60Hash(broken);
 assert.throws(()=>v60Check([v60RowA,broken]),/Broken/);
 assert.throws(()=>v60Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v60Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v60Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.60 denies forged signed receipt, digest conflict and forged GO',()=>{
 const altered=JSON.parse(v60Second.receipts[1]);
 altered.payload.receipt_id='e'.repeat(64);
 const forged=canonical(altered);
 const changed={...v60RowB,receipt_b_id:'e'.repeat(64),
 receipt_b_sha256:sha(forged)};
 changed.entry_sha256=v60Hash(changed);
 assert.throws(()=>v60Check([v60RowA,changed],
 [v60First,{...v60Second,receipts:[v60Second.receipts[0],forged]}]),
 /signature/);
 assert.throws(()=>v60Check(undefined,undefined,undefined,undefined,
 undefined,'f'.repeat(64)),/split-view/);
 const unauthorized=canonical({...JSON.parse(v60Document([v60RowA,v60RowB])),
 release_approved:true});
 assert.throws(()=>v60Verify(unauthorized,[v60First,v60Second],v60Floor,
 v58Head,v55Head,v59PublicationDigest,now),/unauthorized/);
});
test('v7.60 refuses missing original receipts, fork and noncanonical history',()=>{
 const missing={...v60Second,receipts:[v60Second.receipts[0]]};
 assert.throws(()=>v60Check(undefined,[v60First,missing]),/Missing original/);
 const forked={...v60Second,witnessHistoryBytes:canonical({
 ...JSON.parse(v58History),entries:[v57RowA]})};
 assert.throws(()=>v60Check(undefined,[v60First,forked]),/Missing original|fork|rollback/);
 const noncanonical=Buffer.concat([v60Document([v60RowA,v60RowB]),Buffer.from(' ')]);
 assert.throws(()=>v60Verify(noncanonical,[v60First,v60Second],v60Floor,
 v58Head,v55Head,v59PublicationDigest,now),/Noncanonical/);
});


const {verifyPublicationContinuityCheckpoint:v61Verify,DOMAIN:V61_DOMAIN}=
 require('./github-receipt-witness-publication-continuity-checkpoint.cjs');
const v61History=v60Document([v60RowA,v60RowB]);
const v61Head={sequence:2,head:v60RowB.entry_sha256};
const v61Key=crypto.generateKeyPairSync('ed25519');
const v61Trust={
 signerId:'independent-receipt-witness-publication-ledger-reviewer',
 publicKeyPem:v61Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v61Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-receipt-witness-publication-ledger-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v61Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.receipt-witness-publication-continuity-checkpoint/1',
 checkpoint_id:'7'.repeat(64),signer_id:v61Trust.signerId,
 publication_history_sha256:sha(v61History),publication_history_sequence:2,
 publication_history_head_sha256:v60RowB.entry_sha256,
 publication_history_floor_sequence:1,
 publication_history_floor_sha256:v60RowA.entry_sha256,
 witness_history_sequence:v58Head.sequence,witness_history_head_sha256:v58Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,receipt_count:4,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_RECEIPT_WITNESS_PUBLICATION_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V61_DOMAIN),canonical(p)]),
 v61Key.privateKey).toString('base64url')});
}
const v61Args=()=>({publicationHistoryBytes:v61History,
 contexts:[v60First,v60Second],floor:v60Floor,
 latestWitnessPin:v58Head,latestReceiptPin:v55Head,
 latestPublicationDigest:v59PublicationDigest,now,
 checkpointBytes:v61Proof(),checkpointTrust:v61Trust,
 externalPublicationHistoryPin:v61Head});
test('v7.61 independently signed original v7.60 history checkpoint is HOLD-only',()=>{
 const r=v61Verify(v61Args());
 assert.equal(r.result,'PINNED_RECEIPT_WITNESS_PUBLICATION_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.publication_history_sha256,sha(v61History));
 assert.equal(r.publication_history_head_sha256,v60RowB.entry_sha256);
 assert.equal(r.receipt_count,4);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.61 denies changed original receipt history and independent floor rollback',()=>{
 const a=v61Args();
 assert.throws(()=>v61Verify({...a,publicationHistoryBytes:canonical({
 ...JSON.parse(v61History),release_approved:true})}),/unauthorized/);
 assert.throws(()=>v61Verify({...a,externalPublicationHistoryPin:{
 sequence:1,head:v60RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v61Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.61 rejects altered signed checkpoint, spent checkpoint and forged GO',()=>{
 const a=v61Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v61Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v61Verify({...a,spentCheckpointIds:['7'.repeat(64)]}),/replay/);
 assert.throws(()=>v61Verify({...a,checkpointBytes:v61Proof({
 release_approved:true})}),/HOLD boundary/);
});
test('v7.61 rejects historic custodians and signer SPKI pin mismatch',()=>{
 const a=v61Args();
 assert.throws(()=>v61Verify({...a,checkpointTrust:{...v61Trust,
 operatorDomain:v59Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v61Verify({...a,checkpointTrust:{...v61Trust,
 operatorDomain:v58Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v61Verify({...a,checkpointTrust:{...v61Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.61 rejects absent original receipt, noncanonical and stale proof',()=>{
 const a=v61Args();
 assert.throws(()=>v61Verify({...a,contexts:[v60First,{
 ...v60Second,receipts:[v60Second.receipts[0]]}]}),/Missing original/);
 assert.throws(()=>v61Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v61Verify({...a,checkpointBytes:v61Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyPublicationContinuityCheckpointWitness:v62Verify,DOMAIN:V62_DOMAIN}=
 require('./github-receipt-witness-publication-continuity-checkpoint-witness.cjs');
const v62Key=crypto.generateKeyPairSync('ed25519');
const v62Trust={
 witnessId:'separate-publication-history-checkpoint-witness',
 publicKeyPem:v62Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v62Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-publication-history-witness-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v62Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.receipt-witness-publication-checkpoint-witness/1',
 observation_id:'4'.repeat(64),witness_id:v62Trust.witnessId,
 checkpoint_id:'7'.repeat(64),checkpoint_sha256:sha(v61Proof()),
 publication_history_sha256:sha(v61History),publication_history_sequence:2,
 publication_history_head_sha256:v60RowB.entry_sha256,
 publication_history_floor_sequence:1,publication_history_floor_sha256:v60RowA.entry_sha256,
 witness_history_sequence:v58Head.sequence,witness_history_head_sha256:v58Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,receipt_count:4,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_RECEIPT_WITNESS_PUBLICATION_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V62_DOMAIN),canonical(p)]),
 v62Key.privateKey).toString('base64url')});
}
const v62Args=()=>({...v61Args(),externalCheckpointSha256:sha(v61Proof()),
 witnessBytes:v62Proof(),witnessTrust:v62Trust});
test('v7.62 separately signed witness confirms exact v7.61 checkpoint under HOLD',()=>{
 const r=v62Verify(v62Args());
 assert.equal(r.result,'PINNED_RECEIPT_WITNESS_PUBLICATION_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v61Proof()));
 assert.equal(r.publication_history_sha256,sha(v61History));
 assert.equal(r.receipt_count,4);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.62 denies modified checkpoint and absent or divergent independent pin',()=>{
 const a=v62Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v62Verify({...a,checkpointBytes:canonical(changed)}),/independent exact/);
 assert.throws(()=>v62Verify({...a,externalCheckpointSha256:'f'.repeat(64)}),
 /independent exact/);
 assert.throws(()=>v62Verify({...a,externalCheckpointSha256:undefined}),
 /independent exact/);
});
test('v7.62 refuses tampered witness signature, GO and spent observation replay',()=>{
 const a=v62Args(),changed=JSON.parse(a.witnessBytes);
 changed.payload.observation_id='f'.repeat(64);
 assert.throws(()=>v62Verify({...a,witnessBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v62Verify({...a,witnessBytes:v62Proof({
 release_approved:true})}),/forged GO/);
 assert.throws(()=>v62Verify({...a,spentObservationIds:['4'.repeat(64)]}),/replay/);
});
test('v7.62 refuses historical signer overlap and incorrect witness SPKI pin',()=>{
 const a=v62Args();
 assert.throws(()=>v62Verify({...a,witnessTrust:{...v62Trust,
 operatorDomain:v61Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v62Verify({...a,witnessTrust:{...v62Trust,
 operatorDomain:v59Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v62Verify({...a,witnessTrust:{...v62Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.62 denies conflicting proof anchors, noncanonical and stale witness',()=>{
 const a=v62Args();
 assert.throws(()=>v62Verify({...a,witnessBytes:v62Proof({
 publication_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v62Verify({...a,witnessBytes:Buffer.concat([
 a.witnessBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v62Verify({...a,witnessBytes:v62Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {entryFor:v63Entry,entryHash:v63Hash,verifyContinuity:v63Verify}=
 require('./github-publication-checkpoint-witness-continuity.cjs');
const v63WitnessA=v62Proof();
const v63WitnessB=v62Proof({observation_id:'6'.repeat(64)});
const v63Context=proof=>({...v62Args(),witnessBytes:proof});
const v63ContextA=v63Context(v63WitnessA),v63ContextB=v63Context(v63WitnessB);
const v63CheckedA=v62Verify(v63ContextA),v63CheckedB=v62Verify(v63ContextB);
const v63RowA=v63Entry(v63CheckedA,v63WitnessA,v62Trust,1,null);
const v63RowB=v63Entry(v63CheckedB,v63WitnessB,v62Trust,2,v63RowA.entry_sha256);
const v63Document=entries=>canonical({
 schema:'palaco.citadel.atelier.publication-checkpoint-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v63Floor={sequence:1,head:v63RowA.entry_sha256};
const v63Check=(rows=[v63RowA,v63RowB],contexts=[v63ContextA,v63ContextB],
 floor=v63Floor,publicationPin=v61Head,witnessPin=v58Head,
 receiptPin=v55Head,digest=v59PublicationDigest,spent=[])=>
 v63Verify(v63Document(rows),contexts,floor,publicationPin,witnessPin,
 receiptPin,digest,now,spent);
test('v7.63 original signed publication checkpoint witnesses form HOLD-only SHA-256 chain',()=>{
 const r=v63Check();
 assert.equal(r.result,'PINNED_PUBLICATION_CHECKPOINT_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.observation_count,2);
 assert.equal(r.head,v63RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.63 rejects duplicate or spent witness IDs and tampered original Ed25519',()=>{
 const duplicate=v63Entry(v63CheckedA,v63WitnessA,v62Trust,2,v63RowA.entry_sha256);
 assert.throws(()=>v63Check([v63RowA,duplicate],[v63ContextA,v63ContextA]),/Replayed/);
 assert.throws(()=>v63Check(undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,['6'.repeat(64)]),/Replayed/);
 const changed=JSON.parse(v63WitnessB);
 changed.payload.observation_id='f'.repeat(64);
 const forged=canonical(changed);
 const altered={...v63RowB,observation_id:'f'.repeat(64),
 observation_sha256:sha(forged)};
 altered.entry_sha256=v63Hash(altered);
 assert.throws(()=>v63Check([v63RowA,altered],
 [v63ContextA,v63Context(forged)]),/signature/);
});
test('v7.63 denies rollback of independently pinned floor or latest proof anchors',()=>{
 assert.throws(()=>v63Check([v63RowA],[v63ContextA],
 {sequence:2,head:v63RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v63Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v63Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v63Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v63Check(undefined,undefined,undefined,undefined,
 undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.63 detects key substitution, broken chain and forged GO history',()=>{
 const altered={...v63RowB,witness_spki_sha256:'f'.repeat(64)};
 altered.entry_sha256=v63Hash(altered);
 assert.throws(()=>v63Check([v63RowA,altered],[v63ContextA,{
 ...v63ContextB,witnessTrust:{...v62Trust,spkiSha256:'f'.repeat(64)}}]),/key substitution/);
 const broken={...v63RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v63Hash(broken);
 assert.throws(()=>v63Check([v63RowA,broken]),/Broken/);
 const unauthorized=canonical({...JSON.parse(v63Document([v63RowA,v63RowB])),
 release_approved:true});
 assert.throws(()=>v63Verify(unauthorized,[v63ContextA,v63ContextB],
 v63Floor,v61Head,v58Head,v55Head,v59PublicationDigest,now),/unauthorized/);
});
test('v7.63 denies altered original publication history and noncanonical history',()=>{
 const tampered={...v63ContextB,publicationHistoryBytes:canonical({
 ...JSON.parse(v61History),release_approved:true})};
 assert.throws(()=>v63Check(undefined,[v63ContextA,tampered]),
 /Missing original|fork|rollback|unauthorized/);
 const noncanonical=Buffer.concat([v63Document([v63RowA,v63RowB]),Buffer.from(' ')]);
 assert.throws(()=>v63Verify(noncanonical,[v63ContextA,v63ContextB],v63Floor,
 v61Head,v58Head,v55Head,v59PublicationDigest,now),/Noncanonical/);
});


const {verifyWitnessContinuityCheckpoint:v64Verify,DOMAIN:V64_DOMAIN}=
 require('./github-publication-checkpoint-witness-continuity-checkpoint.cjs');
const v64History=v63Document([v63RowA,v63RowB]);
const v64Head={sequence:2,head:v63RowB.entry_sha256};
const v64Key=crypto.generateKeyPairSync('ed25519');
const v64Trust={
 signerId:'separate-publication-witness-continuity-checkpoint-reviewer',
 publicKeyPem:v64Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v64Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-publication-witness-continuity-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v64Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.publication-checkpoint-witness-continuity-checkpoint/1',
 checkpoint_id:'d'.repeat(64),signer_id:v64Trust.signerId,
 witness_history_sha256:sha(v64History),witness_history_sequence:2,
 witness_history_head_sha256:v63RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v63RowA.entry_sha256,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 upstream_witness_sequence:v58Head.sequence,
 upstream_witness_head_sha256:v58Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_PUBLICATION_CHECKPOINT_WITNESS_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V64_DOMAIN),canonical(p)]),
 v64Key.privateKey).toString('base64url')});
}
const v64Args=()=>({witnessHistoryBytes:v64History,
 contexts:[v63ContextA,v63ContextB],floor:v63Floor,
 latestPublicationPin:v61Head,latestWitnessPin:v58Head,latestReceiptPin:v55Head,
 latestPublicationDigest:v59PublicationDigest,now,
 checkpointBytes:v64Proof(),checkpointTrust:v64Trust,
 externalWitnessHistoryPin:v64Head});
test('v7.64 independent signed witness history checkpoint binds exact originals under HOLD',()=>{
 const r=v64Verify(v64Args());
 assert.equal(r.result,'PINNED_PUBLICATION_CHECKPOINT_WITNESS_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.witness_history_sha256,sha(v64History));
 assert.equal(r.witness_history_head_sha256,v63RowB.entry_sha256);
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.64 denies altered original witness history and independent external rollback',()=>{
 const a=v64Args();
 assert.throws(()=>v64Verify({...a,witnessHistoryBytes:canonical({
 ...JSON.parse(v64History),release_approved:true})}),/unauthorized/);
 assert.throws(()=>v64Verify({...a,externalWitnessHistoryPin:{
 sequence:1,head:v63RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v64Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.64 rejects tampered Ed25519 signature, spent checkpoint ID and forged GO',()=>{
 const a=v64Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v64Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v64Verify({...a,spentCheckpointIds:['d'.repeat(64)]}),/replay/);
 assert.throws(()=>v64Verify({...a,checkpointBytes:v64Proof({
 release_approved:true})}),/HOLD boundary/);
});
test('v7.64 denies original signer key/domain overlap and bad SPKI pin',()=>{
 const a=v64Args();
 assert.throws(()=>v64Verify({...a,checkpointTrust:{...v64Trust,
 operatorDomain:v62Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v64Verify({...a,checkpointTrust:{...v64Trust,
 operatorDomain:v59Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v64Verify({...a,checkpointTrust:{...v64Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.64 denies missing original witness, noncanonical and stale checkpoint',()=>{
 const a=v64Args();
 assert.throws(()=>v64Verify({...a,contexts:[v63ContextA,{
 ...v63ContextB,witnessBytes:Buffer.from('') }]}),/Missing original/);
 assert.throws(()=>v64Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v64Verify({...a,checkpointBytes:v64Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyCheckpointAttestation:v65Verify,DOMAIN:V65_DOMAIN}=
 require('./github-publication-witness-checkpoint-attestation.cjs');
const v65Key=crypto.generateKeyPairSync('ed25519');
const v65Trust={
 attesterId:'independent-publication-witness-checkpoint-attester',
 publicKeyPem:v65Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v65Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-publication-witness-checkpoint-attester-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v65Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.publication-witness-checkpoint-attestation/1',
 attestation_id:'8'.repeat(64),attester_id:v65Trust.attesterId,
 checkpoint_id:'d'.repeat(64),checkpoint_sha256:sha(v64Proof()),
 witness_history_sha256:sha(v64History),witness_history_sequence:2,
 witness_history_head_sha256:v63RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v63RowA.entry_sha256,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 upstream_witness_sequence:v58Head.sequence,
 upstream_witness_head_sha256:v58Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_PUBLICATION_WITNESS_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V65_DOMAIN),canonical(p)]),
 v65Key.privateKey).toString('base64url')});
}
const v65Args=()=>({...v64Args(),externalCheckpointSha256:sha(v64Proof()),
 attestationBytes:v65Proof(),attesterTrust:v65Trust});
test('v7.65 independent signed attestation binds original v7.64 checkpoint under HOLD',()=>{
 const r=v65Verify(v65Args());
 assert.equal(r.result,'PINNED_PUBLICATION_WITNESS_CHECKPOINT_ATTESTED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v64Proof()));
 assert.equal(r.witness_history_sha256,sha(v64History));
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.65 denies tampered original checkpoint and independent pin divergence',()=>{
 const a=v65Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v65Verify({...a,checkpointBytes:canonical(changed)}),/independent exact/);
 assert.throws(()=>v65Verify({...a,externalCheckpointSha256:'f'.repeat(64)}),
 /independent exact/);
 assert.throws(()=>v65Verify({...a,externalCheckpointSha256:undefined}),
 /independent exact/);
});
test('v7.65 rejects forged signature, GO authorization and spent attestation replay',()=>{
 const a=v65Args(),changed=JSON.parse(a.attestationBytes);
 changed.payload.attestation_id='f'.repeat(64);
 assert.throws(()=>v65Verify({...a,attestationBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v65Verify({...a,attestationBytes:v65Proof({
 release_approved:true})}),/forged GO/);
 assert.throws(()=>v65Verify({...a,spentAttestationIds:['8'.repeat(64)]}),/replay/);
});
test('v7.65 denies checkpoint signer and earlier operator overlap or wrong SPKI pin',()=>{
 const a=v65Args();
 assert.throws(()=>v65Verify({...a,attesterTrust:{...v65Trust,
 operatorDomain:v64Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v65Verify({...a,attesterTrust:{...v65Trust,
 operatorDomain:v59Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v65Verify({...a,attesterTrust:{...v65Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.65 denies altered anchor, noncanonical signed envelope and stale attestation',()=>{
 const a=v65Args();
 assert.throws(()=>v65Verify({...a,attestationBytes:v65Proof({
 witness_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v65Verify({...a,attestationBytes:Buffer.concat([
 a.attestationBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v65Verify({...a,attestationBytes:v65Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {entryFor:v66Entry,entryHash:v66Hash,verifyContinuity:v66Verify}=
 require('./github-publication-witness-attestation-continuity.cjs');
const v66AttestationA=v65Proof();
const v66AttestationB=v65Proof({attestation_id:'a'.repeat(64)});
const v66Context=proof=>({...v65Args(),attestationBytes:proof});
const v66ContextA=v66Context(v66AttestationA),v66ContextB=v66Context(v66AttestationB);
const v66CheckedA=v65Verify(v66ContextA),v66CheckedB=v65Verify(v66ContextB);
const v66RowA=v66Entry(v66CheckedA,v66AttestationA,v65Trust,1,null);
const v66RowB=v66Entry(v66CheckedB,v66AttestationB,v65Trust,2,v66RowA.entry_sha256);
const v66Document=entries=>canonical({
 schema:'palaco.citadel.atelier.publication-witness-attestation-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v66Floor={sequence:1,head:v66RowA.entry_sha256};
const v66Check=(rows=[v66RowA,v66RowB],contexts=[v66ContextA,v66ContextB],
 floor=v66Floor,witnessPin=v64Head,publicationPin=v61Head,
 upstreamPin=v58Head,receiptPin=v55Head,digest=v59PublicationDigest,spent=[])=>
 v66Verify(v66Document(rows),contexts,floor,witnessPin,publicationPin,
 upstreamPin,receiptPin,digest,now,spent);
test('v7.66 two independently signed attestations form a HOLD-only verified chain',()=>{
 const r=v66Check();
 assert.equal(r.result,'PINNED_PUBLICATION_WITNESS_ATTESTATION_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.attestation_count,2);
 assert.equal(r.head,v66RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.66 rejects duplicated or externally spent attestations and forged Ed25519',()=>{
 const duplicate=v66Entry(v66CheckedA,v66AttestationA,v65Trust,2,v66RowA.entry_sha256);
 assert.throws(()=>v66Check([v66RowA,duplicate],[v66ContextA,v66ContextA]),/Replayed/);
 assert.throws(()=>v66Check(undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,['a'.repeat(64)]),/Replayed/);
 const changed=JSON.parse(v66AttestationB);
 changed.payload.attestation_id='f'.repeat(64);
 const forged=canonical(changed);
 const altered={...v66RowB,attestation_id:'f'.repeat(64),
 attestation_sha256:sha(forged)};
 altered.entry_sha256=v66Hash(altered);
 assert.throws(()=>v66Check([v66RowA,altered],
 [v66ContextA,v66Context(forged)]),/signature/);
});
test('v7.66 refuses historical floor rollback and external witness split-view',()=>{
 assert.throws(()=>v66Check([v66RowA],[v66ContextA],
 {sequence:2,head:v66RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v66Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v66Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v66Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v66Check(undefined,undefined,undefined,undefined,
 undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.66 detects attester key substitution, broken linkage and forged authority',()=>{
 const altered={...v66RowB,attester_spki_sha256:'f'.repeat(64)};
 altered.entry_sha256=v66Hash(altered);
 assert.throws(()=>v66Check([v66RowA,altered],[v66ContextA,{
 ...v66ContextB,attesterTrust:{...v65Trust,spkiSha256:'f'.repeat(64)}}]),/key substitution/);
 const broken={...v66RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v66Hash(broken);
 assert.throws(()=>v66Check([v66RowA,broken]),/Broken/);
 const unauthorized=canonical({...JSON.parse(v66Document([v66RowA,v66RowB])),
 release_approved:true});
 assert.throws(()=>v66Verify(unauthorized,[v66ContextA,v66ContextB],v66Floor,
 v64Head,v61Head,v58Head,v55Head,v59PublicationDigest,now),/unauthorized/);
});
test('v7.66 rejects altered original witness history and noncanonical continuity',()=>{
 const tampered={...v66ContextB,witnessHistoryBytes:canonical({
 ...JSON.parse(v64History),release_approved:true})};
 assert.throws(()=>v66Check(undefined,[v66ContextA,tampered]),
 /Missing original|fork|rollback|unauthorized/);
 const invalid=Buffer.concat([v66Document([v66RowA,v66RowB]),Buffer.from(' ')]);
 assert.throws(()=>v66Verify(invalid,[v66ContextA,v66ContextB],v66Floor,
 v64Head,v61Head,v58Head,v55Head,v59PublicationDigest,now),/Noncanonical/);
});


const {verifyAttestationContinuityCheckpoint:v67Verify,DOMAIN:V67_DOMAIN}=
 require('./github-publication-witness-attestation-continuity-checkpoint.cjs');
const v67History=v66Document([v66RowA,v66RowB]);
const v67Head={sequence:2,head:v66RowB.entry_sha256};
const v67Key=crypto.generateKeyPairSync('ed25519');
const v67Trust={
 signerId:'independent-publication-attestation-history-checkpoint-reviewer',
 publicKeyPem:v67Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v67Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-publication-attestation-history-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v67Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.publication-witness-attestation-continuity-checkpoint/1',
 checkpoint_id:'e'.repeat(64),signer_id:v67Trust.signerId,
 attestation_history_sha256:sha(v67History),attestation_history_sequence:2,
 attestation_history_head_sha256:v66RowB.entry_sha256,
 attestation_history_floor_sequence:1,attestation_history_floor_sha256:v66RowA.entry_sha256,
 witness_history_sequence:v64Head.sequence,witness_history_head_sha256:v64Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 upstream_witness_sequence:v58Head.sequence,
 upstream_witness_head_sha256:v58Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,attestation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_PUBLICATION_WITNESS_ATTESTATION_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V67_DOMAIN),canonical(p)]),
 v67Key.privateKey).toString('base64url')});
}
const v67Args=()=>({attestationHistoryBytes:v67History,
 contexts:[v66ContextA,v66ContextB],floor:v66Floor,
 latestWitnessPin:v64Head,latestPublicationPin:v61Head,
 latestUpstreamWitnessPin:v58Head,latestReceiptPin:v55Head,
 latestPublicationDigest:v59PublicationDigest,now,
 checkpointBytes:v67Proof(),checkpointTrust:v67Trust,
 externalAttestationHistoryPin:v67Head});
test('v7.67 independently signed checkpoint binds exact original v7.66 history under HOLD',()=>{
 const r=v67Verify(v67Args());
 assert.equal(r.result,'PINNED_PUBLICATION_WITNESS_ATTESTATION_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.attestation_history_sha256,sha(v67History));
 assert.equal(r.attestation_history_head_sha256,v66RowB.entry_sha256);
 assert.equal(r.attestation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.67 rejects changed attestation bytes and independently pinned rollback',()=>{
 const a=v67Args();
 assert.throws(()=>v67Verify({...a,attestationHistoryBytes:canonical({
 ...JSON.parse(v67History),release_approved:true})}),/unauthorized/);
 assert.throws(()=>v67Verify({...a,externalAttestationHistoryPin:{
 sequence:1,head:v66RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v67Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.67 rejects forged checkpoint signature, replay and GO authorization',()=>{
 const a=v67Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v67Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v67Verify({...a,spentCheckpointIds:['e'.repeat(64)]}),/replay/);
 assert.throws(()=>v67Verify({...a,checkpointBytes:v67Proof({
 release_approved:true})}),/HOLD boundary/);
});
test('v7.67 refuses attester/custodian operator reuse and incorrect SPKI pin',()=>{
 const a=v67Args();
 assert.throws(()=>v67Verify({...a,checkpointTrust:{...v67Trust,
 operatorDomain:v65Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v67Verify({...a,checkpointTrust:{...v67Trust,
 operatorDomain:v59Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v67Verify({...a,checkpointTrust:{...v67Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.67 refuses missing signed original, noncanonical and stale checkpoint',()=>{
 const a=v67Args();
 assert.throws(()=>v67Verify({...a,contexts:[v66ContextA,{
 ...v66ContextB,attestationBytes:Buffer.from('') }]}),/Missing original/);
 assert.throws(()=>v67Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v67Verify({...a,checkpointBytes:v67Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyAttestationContinuityCheckpointWitness:v68Verify,DOMAIN:V68_DOMAIN}=
 require('./github-publication-attestation-continuity-checkpoint-witness.cjs');
const v68Key=crypto.generateKeyPairSync('ed25519');
const v68Trust={
 witnessId:'separate-attestation-continuity-checkpoint-witness',
 publicKeyPem:v68Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v68Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-attestation-checkpoint-witness-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v68Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.publication-attestation-continuity-checkpoint-witness/1',
 observation_id:'4'.repeat(64),witness_id:v68Trust.witnessId,
 checkpoint_id:'e'.repeat(64),checkpoint_sha256:sha(v67Proof()),
 attestation_history_sha256:sha(v67History),attestation_history_sequence:2,
 attestation_history_head_sha256:v66RowB.entry_sha256,
 attestation_history_floor_sequence:1,attestation_history_floor_sha256:v66RowA.entry_sha256,
 witness_history_sequence:v64Head.sequence,witness_history_head_sha256:v64Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 upstream_witness_sequence:v58Head.sequence,
 upstream_witness_head_sha256:v58Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,attestation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_PUBLICATION_ATTESTATION_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V68_DOMAIN),canonical(p)]),
 v68Key.privateKey).toString('base64url')});
}
const v68Args=()=>({...v67Args(),externalCheckpointSha256:sha(v67Proof()),
 witnessBytes:v68Proof(),witnessTrust:v68Trust});
test('v7.68 independent Ed25519 witness binds exact v7.67 checkpoint under HOLD',()=>{
 const r=v68Verify(v68Args());
 assert.equal(r.result,'PINNED_PUBLICATION_ATTESTATION_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v67Proof()));
 assert.equal(r.attestation_history_sha256,sha(v67History));
 assert.equal(r.attestation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.68 refuses altered original checkpoint and changed or missing external pin',()=>{
 const a=v68Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v68Verify({...a,checkpointBytes:canonical(changed)}),/independently pinned/);
 assert.throws(()=>v68Verify({...a,externalCheckpointSha256:'f'.repeat(64)}),
 /independently pinned/);
 assert.throws(()=>v68Verify({...a,externalCheckpointSha256:undefined}),
 /independently pinned/);
});
test('v7.68 rejects forged witness signature, GO request and spent observation replay',()=>{
 const a=v68Args(),changed=JSON.parse(a.witnessBytes);
 changed.payload.observation_id='f'.repeat(64);
 assert.throws(()=>v68Verify({...a,witnessBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v68Verify({...a,witnessBytes:v68Proof({
 release_approved:true})}),/forged GO/);
 assert.throws(()=>v68Verify({...a,spentObservationIds:['4'.repeat(64)]}),/replay/);
});
test('v7.68 denies earlier attester/operator overlap and mismatched witness SPKI pin',()=>{
 const a=v68Args();
 assert.throws(()=>v68Verify({...a,witnessTrust:{...v68Trust,
 operatorDomain:v67Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v68Verify({...a,witnessTrust:{...v68Trust,
 operatorDomain:v65Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v68Verify({...a,witnessTrust:{...v68Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.68 rejects conflicting historical head, noncanonical and stale witness',()=>{
 const a=v68Args();
 assert.throws(()=>v68Verify({...a,witnessBytes:v68Proof({
 attestation_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v68Verify({...a,witnessBytes:Buffer.concat([
 a.witnessBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v68Verify({...a,witnessBytes:v68Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {entryFor:v69Entry,entryHash:v69Hash,verifyContinuity:v69Verify}=
 require('./github-attestation-checkpoint-witness-continuity.cjs');
const v69WitnessA=v68Proof();
const v69WitnessB=v68Proof({observation_id:'6'.repeat(64)});
const v69Context=proof=>({...v68Args(),witnessBytes:proof});
const v69ContextA=v69Context(v69WitnessA),v69ContextB=v69Context(v69WitnessB);
const v69CheckedA=v68Verify(v69ContextA),v69CheckedB=v68Verify(v69ContextB);
const v69RowA=v69Entry(v69CheckedA,v69WitnessA,v68Trust,1,null);
const v69RowB=v69Entry(v69CheckedB,v69WitnessB,v68Trust,2,v69RowA.entry_sha256);
const v69Document=entries=>canonical({
 schema:'palaco.citadel.atelier.attestation-checkpoint-witness-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v69Floor={sequence:1,head:v69RowA.entry_sha256};
const v69Check=(rows=[v69RowA,v69RowB],contexts=[v69ContextA,v69ContextB],
 floor=v69Floor,attestationPin=v67Head,witnessPin=v64Head,
 publicationPin=v61Head,upstreamPin=v58Head,receiptPin=v55Head,
 digest=v59PublicationDigest,spent=[])=>
 v69Verify(v69Document(rows),contexts,floor,attestationPin,witnessPin,
 publicationPin,upstreamPin,receiptPin,digest,now,spent);
test('v7.69 two independently signed attestation checkpoint witnesses remain HOLD in SHA chain',()=>{
 const r=v69Check();
 assert.equal(r.result,'PINNED_ATTESTATION_CHECKPOINT_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.observation_count,2);
 assert.equal(r.head,v69RowB.entry_sha256);assert.equal(r.release_approved,false);
 assert.equal(r.root_activated,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.69 rejects replayed or externally spent observation and tampered original Ed25519',()=>{
 const duplicated=v69Entry(v69CheckedA,v69WitnessA,v68Trust,2,v69RowA.entry_sha256);
 assert.throws(()=>v69Check([v69RowA,duplicated],[v69ContextA,v69ContextA]),/Replayed/);
 assert.throws(()=>v69Check(undefined,undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,['6'.repeat(64)]),/Replayed/);
 const changed=JSON.parse(v69WitnessB);changed.payload.observation_id='f'.repeat(64);
 const forged=canonical(changed);
 const altered={...v69RowB,observation_id:'f'.repeat(64),observation_sha256:sha(forged)};
 altered.entry_sha256=v69Hash(altered);
 assert.throws(()=>v69Check([v69RowA,altered],
 [v69ContextA,v69Context(forged)]),/signature/);
});
test('v7.69 refuses external floor rollback and latest attestation/witness split-view',()=>{
 assert.throws(()=>v69Check([v69RowA],[v69ContextA],
 {sequence:2,head:v69RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v69Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v69Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v69Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.69 detects silent signing-key replacement, broken predecessor and forged GO',()=>{
 const altered={...v69RowB,witness_spki_sha256:'f'.repeat(64)};
 altered.entry_sha256=v69Hash(altered);
 assert.throws(()=>v69Check([v69RowA,altered],[v69ContextA,{
 ...v69ContextB,witnessTrust:{...v68Trust,spkiSha256:'f'.repeat(64)}}]),/key substitution/);
 const broken={...v69RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v69Hash(broken);
 assert.throws(()=>v69Check([v69RowA,broken]),/Broken/);
 const unauthorized=canonical({...JSON.parse(v69Document([v69RowA,v69RowB])),
 release_approved:true});
 assert.throws(()=>v69Verify(unauthorized,[v69ContextA,v69ContextB],v69Floor,
 v67Head,v64Head,v61Head,v58Head,v55Head,v59PublicationDigest,now),/unauthorized/);
});
test('v7.69 refuses original attestation fork, missing proof and noncanonical history',()=>{
 const tampered={...v69ContextB,attestationHistoryBytes:canonical({
 ...JSON.parse(v67History),release_approved:true})};
 assert.throws(()=>v69Check(undefined,[v69ContextA,tampered]),
 /Missing original|fork|rollback|unauthorized/);
 assert.throws(()=>v69Check(undefined,[v69ContextA,{
 ...v69ContextB,witnessBytes:Buffer.alloc(0)}]),/Missing original/);
 const invalid=Buffer.concat([v69Document([v69RowA,v69RowB]),Buffer.from(' ')]);
 assert.throws(()=>v69Verify(invalid,[v69ContextA,v69ContextB],v69Floor,
 v67Head,v64Head,v61Head,v58Head,v55Head,v59PublicationDigest,now),/Noncanonical/);
});


const {verifyWitnessContinuityCheckpoint:v70Verify,DOMAIN:V70_DOMAIN}=
 require('./github-attestation-checkpoint-witness-continuity-checkpoint.cjs');
const v70History=v69Document([v69RowA,v69RowB]);
const v70Head={sequence:2,head:v69RowB.entry_sha256};
const v70Key=crypto.generateKeyPairSync('ed25519');
const v70Trust={
 signerId:'independent-attestation-witness-history-checkpoint-reviewer',
 publicKeyPem:v70Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v70Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-attestation-witness-history-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v70Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.attestation-checkpoint-witness-continuity-checkpoint/1',
 checkpoint_id:'d'.repeat(64),signer_id:v70Trust.signerId,
 witness_history_sha256:sha(v70History),witness_history_sequence:2,
 witness_history_head_sha256:v69RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v69RowA.entry_sha256,
 attestation_history_sequence:v67Head.sequence,
 attestation_history_head_sha256:v67Head.head,
 upstream_witness_sequence:v64Head.sequence,
 upstream_witness_head_sha256:v64Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_CHECKPOINT_WITNESS_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V70_DOMAIN),canonical(p)]),
 v70Key.privateKey).toString('base64url')});
}
const v70Args=()=>({witnessHistoryBytes:v70History,
 contexts:[v69ContextA,v69ContextB],floor:v69Floor,
 latestAttestationPin:v67Head,latestWitnessPin:v64Head,
 latestPublicationPin:v61Head,latestUpstreamWitnessPin:v58Head,
 latestReceiptPin:v55Head,latestPublicationDigest:v59PublicationDigest,now,
 checkpointBytes:v70Proof(),checkpointTrust:v70Trust,
 externalWitnessHistoryPin:v70Head});
test('v7.70 signs and independently verifies complete v7.69 witness history under HOLD',()=>{
 const r=v70Verify(v70Args());
 assert.equal(r.result,'PINNED_ATTESTATION_CHECKPOINT_WITNESS_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.witness_history_sha256,sha(v70History));
 assert.equal(r.witness_history_head_sha256,v69RowB.entry_sha256);
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.70 refuses altered historical proof and independently pinned rollback',()=>{
 const a=v70Args();
 assert.throws(()=>v70Verify({...a,witnessHistoryBytes:canonical({
 ...JSON.parse(v70History),release_approved:true})}),/unauthorized/);
 assert.throws(()=>v70Verify({...a,externalWitnessHistoryPin:{
 sequence:1,head:v69RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v70Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.70 refuses forged signature, spent checkpoint and forged GO',()=>{
 const a=v70Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v70Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v70Verify({...a,spentCheckpointIds:['d'.repeat(64)]}),/replay/);
 assert.throws(()=>v70Verify({...a,checkpointBytes:v70Proof({
 release_approved:true})}),/HOLD boundary/);
});
test('v7.70 blocks historic signer/domain overlap and changed SPKI pin',()=>{
 const a=v70Args();
 assert.throws(()=>v70Verify({...a,checkpointTrust:{...v70Trust,
 operatorDomain:v68Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v70Verify({...a,checkpointTrust:{...v70Trust,
 operatorDomain:v65Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v70Verify({...a,checkpointTrust:{...v70Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.70 rejects absent original witness, noncanonical signed envelope and stale time',()=>{
 const a=v70Args();
 assert.throws(()=>v70Verify({...a,contexts:[v69ContextA,{
 ...v69ContextB,witnessBytes:Buffer.alloc(0)}]}),/Missing original/);
 assert.throws(()=>v70Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v70Verify({...a,checkpointBytes:v70Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});


const {verifyCheckpointAttestation:v71Verify,DOMAIN:V71_DOMAIN}=
 require('./github-attestation-witness-checkpoint-attestation.cjs');
const v71Key=crypto.generateKeyPairSync('ed25519');
const v71Trust={
 attesterId:'independent-attestation-witness-checkpoint-attester',
 publicKeyPem:v71Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v71Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-attestation-witness-checkpoint-attester-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v71Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.attestation-witness-checkpoint-attestation/1',
 attestation_id:'8'.repeat(64),attester_id:v71Trust.attesterId,
 checkpoint_id:'d'.repeat(64),checkpoint_sha256:sha(v70Proof()),
 witness_history_sha256:sha(v70History),witness_history_sequence:2,
 witness_history_head_sha256:v69RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v69RowA.entry_sha256,
 attestation_history_sequence:v67Head.sequence,
 attestation_history_head_sha256:v67Head.head,
 upstream_witness_sequence:v64Head.sequence,
 upstream_witness_head_sha256:v64Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V71_DOMAIN),canonical(p)]),
 v71Key.privateKey).toString('base64url')});
}
const v71Args=()=>({...v70Args(),externalCheckpointSha256:sha(v70Proof()),
 attestationBytes:v71Proof(),attesterTrust:v71Trust});
test('v7.71 Ed25519 attester independently binds exact v7.70 checkpoint under HOLD',()=>{
 const r=v71Verify(v71Args());
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v70Proof()));
 assert.equal(r.witness_history_sha256,sha(v70History));
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.71 refuses changed original checkpoint and missing or divergent SHA-256 pin',()=>{
 const a=v71Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v71Verify({...a,checkpointBytes:canonical(changed)}),/independently pinned/);
 assert.throws(()=>v71Verify({...a,externalCheckpointSha256:'f'.repeat(64)}),
 /independently pinned/);
 assert.throws(()=>v71Verify({...a,externalCheckpointSha256:undefined}),
 /independently pinned/);
});
test('v7.71 rejects invalid signature, forged GO and spent attestation replay',()=>{
 const a=v71Args(),changed=JSON.parse(a.attestationBytes);
 changed.payload.attestation_id='f'.repeat(64);
 assert.throws(()=>v71Verify({...a,attestationBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v71Verify({...a,attestationBytes:v71Proof({
 release_approved:true})}),/forged GO/);
 assert.throws(()=>v71Verify({...a,spentAttestationIds:['8'.repeat(64)]}),/replay/);
});
test('v7.71 denies checkpoint signer/historical operator overlap and forged SPKI',()=>{
 const a=v71Args();
 assert.throws(()=>v71Verify({...a,attesterTrust:{...v71Trust,
 operatorDomain:v70Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v71Verify({...a,attesterTrust:{...v71Trust,
 operatorDomain:v68Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v71Verify({...a,attesterTrust:{...v71Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.71 rejects altered historic anchor, noncanonical signed envelope and stale time',()=>{
 const a=v71Args();
 assert.throws(()=>v71Verify({...a,attestationBytes:v71Proof({
 witness_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v71Verify({...a,attestationBytes:Buffer.concat([
 a.attestationBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v71Verify({...a,attestationBytes:v71Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});

const {entryFor:v72Entry,entryHash:v72Hash,verifyContinuity:v72Verify}=
 require('./github-attestation-witness-checkpoint-attestation-continuity.cjs');
const v72AttestationA=v71Proof();
const v72AttestationB=v71Proof({attestation_id:'a'.repeat(64)});
const v72Context=proof=>({...v71Args(),attestationBytes:proof});
const v72ContextA=v72Context(v72AttestationA),v72ContextB=v72Context(v72AttestationB);
const v72CheckedA=v71Verify(v72ContextA),v72CheckedB=v71Verify(v72ContextB);
const v72RowA=v72Entry(v72CheckedA,v72AttestationA,v71Trust,1,null);
const v72RowB=v72Entry(v72CheckedB,v72AttestationB,v71Trust,2,v72RowA.entry_sha256);
const v72Document=entries=>canonical({
 schema:'palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v72Floor={sequence:1,head:v72RowA.entry_sha256};
const v72Check=(rows=[v72RowA,v72RowB],contexts=[v72ContextA,v72ContextB],
 floor=v72Floor,witnessPin=v70Head,publicationPin=v61Head,
 upstreamPin=v64Head,receiptPin=v55Head,digest=v59PublicationDigest,spent=[])=>
 v72Verify(v72Document(rows),contexts,floor,witnessPin,publicationPin,
 upstreamPin,receiptPin,digest,now,spent);
test('v7.72 two independently signed attestations form a HOLD-only verified chain',()=>{
 const r=v72Check();
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTATION_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.attestation_count,2);
 assert.equal(r.head,v72RowB.entry_sha256);
 assert.equal(r.release_approved,false);assert.equal(r.root_activated,false);
});
test('v7.72 rejects duplicated or externally spent attestations and forged Ed25519',()=>{
 const duplicate=v72Entry(v72CheckedA,v72AttestationA,v71Trust,2,v72RowA.entry_sha256);
 assert.throws(()=>v72Check([v72RowA,duplicate],[v72ContextA,v72ContextA]),/Replayed/);
 assert.throws(()=>v72Check(undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,['a'.repeat(64)]),/Replayed/);
 const changed=JSON.parse(v72AttestationB);
 changed.payload.attestation_id='f'.repeat(64);
 const forged=canonical(changed);
 const altered={...v72RowB,attestation_id:'f'.repeat(64),
 attestation_sha256:sha(forged)};
 altered.entry_sha256=v72Hash(altered);
 assert.throws(()=>v72Check([v72RowA,altered],
 [v72ContextA,v72Context(forged)]),/signature/);
});
test('v7.72 refuses historical floor rollback and external witness split-view',()=>{
 assert.throws(()=>v72Check([v72RowA],[v72ContextA],
 {sequence:2,head:v72RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v72Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v72Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v72Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v72Check(undefined,undefined,undefined,undefined,
 undefined,{sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.72 detects attester key substitution, broken linkage and forged authority',()=>{
 const altered={...v72RowB,attester_spki_sha256:'f'.repeat(64)};
 altered.entry_sha256=v72Hash(altered);
 assert.throws(()=>v72Check([v72RowA,altered],[v72ContextA,{
 ...v72ContextB,attesterTrust:{...v71Trust,spkiSha256:'f'.repeat(64)}}]),/key substitution/);
 const broken={...v72RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v72Hash(broken);
 assert.throws(()=>v72Check([v72RowA,broken]),/Broken/);
 const unauthorized=canonical({...JSON.parse(v72Document([v72RowA,v72RowB])),
 release_approved:true});
 assert.throws(()=>v72Verify(unauthorized,[v72ContextA,v72ContextB],v72Floor,
 v70Head,v61Head,v64Head,v55Head,v59PublicationDigest,now),/unauthorized/);
});
test('v7.72 rejects altered original witness history and noncanonical continuity',()=>{
 const tampered={...v72ContextB,witnessHistoryBytes:canonical({
 ...JSON.parse(v70History),release_approved:true})};
 assert.throws(()=>v72Check(undefined,[v72ContextA,tampered]),
 /Missing original|fork|rollback|unauthorized/);
 const invalid=Buffer.concat([v72Document([v72RowA,v72RowB]),Buffer.from(' ')]);
 assert.throws(()=>v72Verify(invalid,[v72ContextA,v72ContextB],v72Floor,
 v70Head,v61Head,v64Head,v55Head,v59PublicationDigest,now),/Noncanonical/);
});



const {verifyAttestationContinuityCheckpoint:v73Verify,DOMAIN:V73_DOMAIN}=
 require('./github-attestation-witness-checkpoint-attestation-continuity-checkpoint.cjs');
const v73History=v72Document([v72RowA,v72RowB]);
const v73Head={sequence:2,head:v72RowB.entry_sha256};
const v73Key=crypto.generateKeyPairSync('ed25519');
const v73Trust={
 signerId:'independent-attestation-witness-attester-history-checkpoint-reviewer',
 publicKeyPem:v73Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v73Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-attestation-witness-attester-history-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v73Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity-checkpoint/1',
 checkpoint_id:'e'.repeat(64),signer_id:v73Trust.signerId,
 attestation_history_sha256:sha(v73History),attestation_history_sequence:2,
 attestation_history_head_sha256:v72RowB.entry_sha256,
 attestation_history_floor_sequence:1,attestation_history_floor_sha256:v72RowA.entry_sha256,
 witness_history_sequence:v70Head.sequence,witness_history_head_sha256:v70Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 upstream_witness_sequence:v64Head.sequence,
 upstream_witness_head_sha256:v64Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,attestation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTATION_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V73_DOMAIN),canonical(p)]),
 v73Key.privateKey).toString('base64url')});
}
const v73Args=()=>({attestationHistoryBytes:v73History,
 contexts:[v72ContextA,v72ContextB],floor:v72Floor,
 latestWitnessPin:v70Head,latestPublicationPin:v61Head,
 latestUpstreamWitnessPin:v64Head,latestReceiptPin:v55Head,
 latestPublicationDigest:v59PublicationDigest,now,
 checkpointBytes:v73Proof(),checkpointTrust:v73Trust,
 externalAttestationHistoryPin:v73Head});
test('v7.73 independently signed checkpoint binds exact original v7.72 history under HOLD',()=>{
 const r=v73Verify(v73Args());
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTATION_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.attestation_history_sha256,sha(v73History));
 assert.equal(r.attestation_history_head_sha256,v72RowB.entry_sha256);
 assert.equal(r.attestation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.73 rejects changed attestation bytes and independently pinned rollback',()=>{
 const a=v73Args();
 assert.throws(()=>v73Verify({...a,attestationHistoryBytes:canonical({
 ...JSON.parse(v73History),release_approved:true})}),/unauthorized/);
 assert.throws(()=>v73Verify({...a,externalAttestationHistoryPin:{
 sequence:1,head:v72RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v73Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.73 rejects forged checkpoint signature, replay and GO authorization',()=>{
 const a=v73Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v73Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v73Verify({...a,spentCheckpointIds:['e'.repeat(64)]}),/replay/);
 assert.throws(()=>v73Verify({...a,checkpointBytes:v73Proof({
 release_approved:true})}),/HOLD boundary/);
});
test('v7.73 refuses attester/custodian operator reuse and incorrect SPKI pin',()=>{
 const a=v73Args();
 assert.throws(()=>v73Verify({...a,checkpointTrust:{...v73Trust,
 operatorDomain:v65Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v73Verify({...a,checkpointTrust:{...v73Trust,
 operatorDomain:v59Trusts[0].operatorDomain}}),/overlaps/);
 assert.throws(()=>v73Verify({...a,checkpointTrust:{...v73Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.73 refuses missing signed original, noncanonical and stale checkpoint',()=>{
 const a=v73Args();
 assert.throws(()=>v73Verify({...a,contexts:[v72ContextA,{
 ...v72ContextB,attestationBytes:Buffer.from('') }]}),/Missing original/);
 assert.throws(()=>v73Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v73Verify({...a,checkpointBytes:v73Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});



const {verifyAttestationContinuityCheckpointWitness:v74Verify,DOMAIN:V74_DOMAIN}=
 require('./github-attestation-witness-attestation-continuity-checkpoint-witness.cjs');
const v74Key=crypto.generateKeyPairSync('ed25519');
const v74Trust={
 witnessId:'separate-attestation-attester-continuity-checkpoint-witness',
 publicKeyPem:v74Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v74Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-attestation-attester-checkpoint-witness-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v74Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.attestation-witness-attestation-continuity-checkpoint-witness/1',
 observation_id:'4'.repeat(64),witness_id:v74Trust.witnessId,
 checkpoint_id:'e'.repeat(64),checkpoint_sha256:sha(v73Proof()),
 attestation_history_sha256:sha(v73History),attestation_history_sequence:2,
 attestation_history_head_sha256:v72RowB.entry_sha256,
 attestation_history_floor_sequence:1,attestation_history_floor_sha256:v72RowA.entry_sha256,
 witness_history_sequence:v70Head.sequence,witness_history_head_sha256:v70Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 upstream_witness_sequence:v64Head.sequence,
 upstream_witness_head_sha256:v64Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,attestation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V74_DOMAIN),canonical(p)]),
 v74Key.privateKey).toString('base64url')});
}
const v74Args=()=>({...v73Args(),externalCheckpointSha256:sha(v73Proof()),
 witnessBytes:v74Proof(),witnessTrust:v74Trust});
test('v7.74 independent Ed25519 witness binds exact v7.73 checkpoint under HOLD',()=>{
 const r=v74Verify(v74Args());
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v73Proof()));
 assert.equal(r.attestation_history_sha256,sha(v73History));
 assert.equal(r.attestation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.evidence_usable,false);
});
test('v7.74 refuses altered original checkpoint and changed or missing external pin',()=>{
 const a=v74Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v74Verify({...a,checkpointBytes:canonical(changed)}),/independently pinned/);
 assert.throws(()=>v74Verify({...a,externalCheckpointSha256:'f'.repeat(64)}),
 /independently pinned/);
 assert.throws(()=>v74Verify({...a,externalCheckpointSha256:undefined}),
 /independently pinned/);
});
test('v7.74 rejects forged witness signature, GO request and spent observation replay',()=>{
 const a=v74Args(),changed=JSON.parse(a.witnessBytes);
 changed.payload.observation_id='f'.repeat(64);
 assert.throws(()=>v74Verify({...a,witnessBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v74Verify({...a,witnessBytes:v74Proof({
 release_approved:true})}),/forged GO/);
 assert.throws(()=>v74Verify({...a,spentObservationIds:['4'.repeat(64)]}),/replay/);
});
test('v7.74 denies earlier attester/operator overlap and mismatched witness SPKI pin',()=>{
 const a=v74Args();
 assert.throws(()=>v74Verify({...a,witnessTrust:{...v74Trust,
 operatorDomain:v73Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v74Verify({...a,witnessTrust:{...v74Trust,
 operatorDomain:v65Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v74Verify({...a,witnessTrust:{...v74Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.74 rejects conflicting historical head, noncanonical and stale witness',()=>{
 const a=v74Args();
 assert.throws(()=>v74Verify({...a,witnessBytes:v74Proof({
 attestation_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v74Verify({...a,witnessBytes:Buffer.concat([
 a.witnessBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v74Verify({...a,witnessBytes:v74Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});



const {entryFor:v75Entry,entryHash:v75Hash,verifyContinuity:v75Verify}=
 require('./github-attestation-witness-attestation-checkpoint-continuity.cjs');
const v75WitnessA=v74Proof();
const v75WitnessB=v74Proof({observation_id:'6'.repeat(64)});
const v75Context=proof=>({...v74Args(),witnessBytes:proof});
const v75ContextA=v75Context(v75WitnessA),v75ContextB=v75Context(v75WitnessB);
const v75CheckedA=v74Verify(v75ContextA),v75CheckedB=v74Verify(v75ContextB);
const v75RowA=v75Entry(v75CheckedA,v75WitnessA,v74Trust,1,null);
const v75RowB=v75Entry(v75CheckedB,v75WitnessB,v74Trust,2,v75RowA.entry_sha256);
const v75Document=entries=>canonical({
 schema:'palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity/1',
 repository:'Maurits-pixe/PALACO-Citadel',entries,
 decision:'HOLD',publication:'DENY',release_approved:false});
const v75Floor={sequence:1,head:v75RowA.entry_sha256};
const v75Check=(rows=[v75RowA,v75RowB],contexts=[v75ContextA,v75ContextB],
 floor=v75Floor,attestationPin=v73Head,witnessPin=v70Head,
 publicationPin=v61Head,upstreamPin=v64Head,receiptPin=v55Head,
 digest=v59PublicationDigest,spent=[])=>
 v75Verify(v75Document(rows),contexts,floor,attestationPin,witnessPin,
 publicationPin,upstreamPin,receiptPin,digest,now,spent);
test('v7.75 two independently signed attestation checkpoint witnesses remain HOLD in SHA chain',()=>{
 const r=v75Check();
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_ATTESTATION_CHECKPOINT_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.sequence,2);assert.equal(r.observation_count,2);
 assert.equal(r.head,v75RowB.entry_sha256);assert.equal(r.release_approved,false);
 assert.equal(r.root_activated,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.75 rejects replayed or externally spent observation and tampered original Ed25519',()=>{
 const duplicated=v75Entry(v75CheckedA,v75WitnessA,v74Trust,2,v75RowA.entry_sha256);
 assert.throws(()=>v75Check([v75RowA,duplicated],[v75ContextA,v75ContextA]),/Replayed/);
 assert.throws(()=>v75Check(undefined,undefined,undefined,undefined,undefined,
 undefined,undefined,undefined,undefined,['6'.repeat(64)]),/Replayed/);
 const changed=JSON.parse(v75WitnessB);changed.payload.observation_id='f'.repeat(64);
 const forged=canonical(changed);
 const altered={...v75RowB,observation_id:'f'.repeat(64),observation_sha256:sha(forged)};
 altered.entry_sha256=v75Hash(altered);
 assert.throws(()=>v75Check([v75RowA,altered],
 [v75ContextA,v75Context(forged)]),/signature/);
});
test('v7.75 refuses external floor rollback and latest attestation/witness split-view',()=>{
 assert.throws(()=>v75Check([v75RowA],[v75ContextA],
 {sequence:2,head:v75RowB.entry_sha256}),/rollback/);
 assert.throws(()=>v75Check(undefined,undefined,
 {sequence:1,head:'f'.repeat(64)}),/divergent/);
 assert.throws(()=>v75Check(undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
 assert.throws(()=>v75Check(undefined,undefined,undefined,undefined,
 {sequence:2,head:'f'.repeat(64)}),/split-view/);
});
test('v7.75 detects silent signing-key replacement, broken predecessor and forged GO',()=>{
 const altered={...v75RowB,witness_spki_sha256:'f'.repeat(64)};
 altered.entry_sha256=v75Hash(altered);
 assert.throws(()=>v75Check([v75RowA,altered],[v75ContextA,{
 ...v75ContextB,witnessTrust:{...v74Trust,spkiSha256:'f'.repeat(64)}}]),/key substitution/);
 const broken={...v75RowB,previous_sha256:'f'.repeat(64)};
 broken.entry_sha256=v75Hash(broken);
 assert.throws(()=>v75Check([v75RowA,broken]),/Broken/);
 const unauthorized=canonical({...JSON.parse(v75Document([v75RowA,v75RowB])),
 release_approved:true});
 assert.throws(()=>v75Verify(unauthorized,[v75ContextA,v75ContextB],v75Floor,
 v73Head,v70Head,v61Head,v64Head,v55Head,v59PublicationDigest,now),/unauthorized/);
});
test('v7.75 refuses original attestation fork, missing proof and noncanonical history',()=>{
 const tampered={...v75ContextB,attestationHistoryBytes:canonical({
 ...JSON.parse(v73History),release_approved:true})};
 assert.throws(()=>v75Check(undefined,[v75ContextA,tampered]),
 /Missing original|fork|rollback|unauthorized/);
 assert.throws(()=>v75Check(undefined,[v75ContextA,{
 ...v75ContextB,witnessBytes:Buffer.alloc(0)}]),/Missing original/);
 const invalid=Buffer.concat([v75Document([v75RowA,v75RowB]),Buffer.from(' ')]);
 assert.throws(()=>v75Verify(invalid,[v75ContextA,v75ContextB],v75Floor,
 v73Head,v70Head,v61Head,v64Head,v55Head,v59PublicationDigest,now),/Noncanonical/);
});



const {verifyWitnessContinuityCheckpoint:v76Verify,DOMAIN:V76_DOMAIN}=
 require('./github-attestation-witness-attestation-checkpoint-continuity-checkpoint.cjs');
const v76History=v75Document([v75RowA,v75RowB]);
const v76Head={sequence:2,head:v75RowB.entry_sha256};
const v76Key=crypto.generateKeyPairSync('ed25519');
const v76Trust={
 signerId:'independent-attestation-attester-witness-history-checkpoint-reviewer',
 publicKeyPem:v76Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v76Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-attestation-attester-witness-history-checkpoint-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v76Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity-checkpoint/1',
 checkpoint_id:'d'.repeat(64),signer_id:v76Trust.signerId,
 witness_history_sha256:sha(v76History),witness_history_sequence:2,
 witness_history_head_sha256:v75RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v75RowA.entry_sha256,
 attestation_history_sequence:v73Head.sequence,
 attestation_history_head_sha256:v73Head.head,
 upstream_witness_sequence:v70Head.sequence,
 upstream_witness_head_sha256:v70Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_ATTESTATION_HISTORY_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V76_DOMAIN),canonical(p)]),
 v76Key.privateKey).toString('base64url')});
}
const v76Args=()=>({witnessHistoryBytes:v76History,
 contexts:[v75ContextA,v75ContextB],floor:v75Floor,
 latestAttestationPin:v73Head,latestWitnessPin:v70Head,
 latestPublicationPin:v61Head,latestUpstreamWitnessPin:v64Head,
 latestReceiptPin:v55Head,latestPublicationDigest:v59PublicationDigest,now,
 checkpointBytes:v76Proof(),checkpointTrust:v76Trust,
 externalWitnessHistoryPin:v76Head});
test('v7.76 signs and independently verifies complete v7.69 witness history under HOLD',()=>{
 const r=v76Verify(v76Args());
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_ATTESTATION_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY');
 assert.equal(r.witness_history_sha256,sha(v76History));
 assert.equal(r.witness_history_head_sha256,v75RowB.entry_sha256);
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.76 refuses altered historical proof and independently pinned rollback',()=>{
 const a=v76Args();
 assert.throws(()=>v76Verify({...a,witnessHistoryBytes:canonical({
 ...JSON.parse(v76History),release_approved:true})}),/unauthorized/);
 assert.throws(()=>v76Verify({...a,externalWitnessHistoryPin:{
 sequence:1,head:v75RowA.entry_sha256}}),/split-view/);
 assert.throws(()=>v76Verify({...a,floor:{sequence:1,head:'f'.repeat(64)}}),
 /divergent/);
});
test('v7.76 refuses forged signature, spent checkpoint and forged GO',()=>{
 const a=v76Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v76Verify({...a,checkpointBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v76Verify({...a,spentCheckpointIds:['d'.repeat(64)]}),/replay/);
 assert.throws(()=>v76Verify({...a,checkpointBytes:v76Proof({
 release_approved:true})}),/HOLD boundary/);
});
test('v7.76 blocks historic signer/domain overlap and changed SPKI pin',()=>{
 const a=v76Args();
 assert.throws(()=>v76Verify({...a,checkpointTrust:{...v76Trust,
 operatorDomain:v68Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v76Verify({...a,checkpointTrust:{...v76Trust,
 operatorDomain:v65Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v76Verify({...a,checkpointTrust:{...v76Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.76 rejects absent original witness, noncanonical signed envelope and stale time',()=>{
 const a=v76Args();
 assert.throws(()=>v76Verify({...a,contexts:[v75ContextA,{
 ...v75ContextB,witnessBytes:Buffer.alloc(0)}]}),/Missing original/);
 assert.throws(()=>v76Verify({...a,checkpointBytes:Buffer.concat([
 a.checkpointBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v76Verify({...a,checkpointBytes:v76Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});



const {verifyCheckpointWitness:v77Verify,DOMAIN:V77_DOMAIN}=
 require('./github-attestation-witness-continuity-checkpoint-witness.cjs');
const v77Key=crypto.generateKeyPairSync('ed25519');
const v77Trust={
 witnessId:'independent-v77-attestation-checkpoint-witness',
 publicKeyPem:v77Key.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(v77Key.publicKey.export({format:'der',type:'spki'})),
 operatorDomain:'separate-v77-attestation-checkpoint-witness-operator',
 archiveOperatorDomain:'archive-owner',status:'ACTIVE'};
function v77Proof(patch={}){
 const p={schema:'palaco.citadel.atelier.attestation-witness-attestation-continuity-checkpoint-witness/1',
 observation_id:'b'.repeat(64),witness_id:v77Trust.witnessId,
 checkpoint_id:'d'.repeat(64),checkpoint_sha256:sha(v76Proof()),
 witness_history_sha256:sha(v76History),witness_history_sequence:2,
 witness_history_head_sha256:v75RowB.entry_sha256,
 witness_history_floor_sequence:1,witness_history_floor_sha256:v75RowA.entry_sha256,
 attestation_history_sequence:v73Head.sequence,
 attestation_history_head_sha256:v73Head.head,
 upstream_witness_sequence:v70Head.sequence,
 upstream_witness_head_sha256:v70Head.head,
 publication_history_sequence:v61Head.sequence,
 publication_history_head_sha256:v61Head.head,
 receipt_history_sequence:v55Head.sequence,receipt_history_head_sha256:v55Head.head,
 publication_digest_sha256:v59PublicationDigest,observation_count:2,
 observed_at:'2026-11-29T09:00:00Z',
 action:'ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(V77_DOMAIN),canonical(p)]),
 v77Key.privateKey).toString('base64url')});
}
const v77Args=()=>({...v76Args(),externalCheckpointSha256:sha(v76Proof()),
 witnessBytes:v77Proof(),witnessTrust:v77Trust});
test('v7.77 Ed25519 witness independently binds exact v7.76 checkpoint under HOLD',()=>{
 const r=v77Verify(v77Args());
 assert.equal(r.result,'PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY');
 assert.equal(r.checkpoint_sha256,sha(v76Proof()));
 assert.equal(r.witness_history_sha256,sha(v76History));
 assert.equal(r.observation_count,2);assert.equal(r.root_activated,false);
 assert.equal(r.release_approved,false);assert.equal(r.remote_custody_proven,false);
});
test('v7.77 refuses changed original checkpoint and missing or divergent SHA-256 pin',()=>{
 const a=v77Args(),changed=JSON.parse(a.checkpointBytes);
 changed.payload.checkpoint_id='f'.repeat(64);
 assert.throws(()=>v77Verify({...a,checkpointBytes:canonical(changed)}),/independently pinned/);
 assert.throws(()=>v77Verify({...a,externalCheckpointSha256:'f'.repeat(64)}),
 /independently pinned/);
 assert.throws(()=>v77Verify({...a,externalCheckpointSha256:undefined}),
 /independently pinned/);
});
test('v7.77 rejects invalid signature, forged GO and spent attestation replay',()=>{
 const a=v77Args(),changed=JSON.parse(a.witnessBytes);
 changed.payload.observation_id='f'.repeat(64);
 assert.throws(()=>v77Verify({...a,witnessBytes:canonical(changed)}),/signature/);
 assert.throws(()=>v77Verify({...a,witnessBytes:v77Proof({
 release_approved:true})}),/forged GO/);
 assert.throws(()=>v77Verify({...a,spentObservationIds:['b'.repeat(64)]}),/replay/);
});
test('v7.77 denies checkpoint signer/historical operator overlap and forged SPKI',()=>{
 const a=v77Args();
 assert.throws(()=>v77Verify({...a,witnessTrust:{...v77Trust,
 operatorDomain:v76Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v77Verify({...a,witnessTrust:{...v77Trust,
 operatorDomain:v68Trust.operatorDomain}}),/overlaps/);
 assert.throws(()=>v77Verify({...a,witnessTrust:{...v77Trust,
 spkiSha256:'f'.repeat(64)}}),/SPKI pin/);
});
test('v7.77 rejects altered historic anchor, noncanonical signed envelope and stale time',()=>{
 const a=v77Args();
 assert.throws(()=>v77Verify({...a,witnessBytes:v77Proof({
 witness_history_head_sha256:'f'.repeat(64)})}),/split-view/);
 assert.throws(()=>v77Verify({...a,witnessBytes:Buffer.concat([
 a.witnessBytes,Buffer.from(' ')])}),/Noncanonical/);
 assert.throws(()=>v77Verify({...a,witnessBytes:v77Proof({
 observed_at:'2026-11-20T09:00:00Z'})}),/Stale/);
});

