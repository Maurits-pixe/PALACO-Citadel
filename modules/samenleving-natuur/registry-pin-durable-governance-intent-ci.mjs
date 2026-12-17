// v43 CI-only durable governance intent and exact-head crash reconciliation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {readRecoveryExecutionWitness,recoveryExecutionNonce} from './registry-pin-recovery-execution-witness-ci.mjs';
import {executionFreshnessScope,readExecutionFreshness,MAX_FRESH_PERMIT} from './registry-pin-execution-freshness-proof-ci.mjs';
import {readPortableRevocationAnchor,MAX_ANCHORED_PERMIT} from './registry-pin-portable-revocation-anchor-ci.mjs';
import {existsSync,statSync} from 'node:fs';
import {openWitnessSuccessionCustody} from './registry-pin-witness-succession-custody-ci.mjs';
import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function fileId(path){if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
export function openGovernanceIntentJournal(path,custodyPath,leftPath,rightPath,custodyConfig,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('READ_ONLY_MODE');
 gate();const c=parse(custodyConfig),g=parse(c.governanceConfig),policy=g.writerPolicy??null;
 const sources=[custodyPath,leftPath,rightPath],ids=sources.map(fileId);
 if(new Set(ids).size!==3||typeof path!=='string'||!path||path===':memory:'||existsSync(path)&&ids.includes(fileId(path)))throw Error('SOURCE_ALIAS');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-IDENTITY-V43',hash(custodyConfig)]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-GENESIS-V43',identity]));
 const dual=policy!==null&&Object.hasOwn(policy,'coWriterPin');
 const cancellable=dual&&policy.cancellation===true;
 const anchored=cancellable&&Object.hasOwn(policy,'anchorKeys');
 const fresh=anchored&&Object.hasOwn(policy,'freshnessKeys');
 const recovery=fresh&&policy.abandonmentFence===true&&policy.recoveryGate===true;
 const witnessed=recovery&&Object.hasOwn(policy,'recoveryWitnessKeys');
 const external=witnessed&&Object.hasOwn(policy,'externalAnchorPolicy');
 const permitLimit=fresh?MAX_FRESH_PERMIT:anchored?MAX_ANCHORED_PERMIT:4096;
 const cancelGenesis=hash(JSON.stringify(['PALACO-CITADEL-INTENT-CANCELLATION-GENESIS-V46',identity]));
 const attestationIdentity=dual?hash(JSON.stringify(['PALACO-CITADEL-EXECUTION-ATTESTATION-IDENTITY-V44',identity,policy.writerPin,policy.attestorPin])):null;
 const attestationGenesis=dual?hash(JSON.stringify(['PALACO-CITADEL-EXECUTION-ATTESTATION-GENESIS-V44',attestationIdentity])):null;
 const attestor=dual?createPublicKey(policy.attestorPem):null;
 if(dual&&(!hex(policy.attestorPin)||attestor.asymmetricKeyType!=='ec'||attestor.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(attestor.export({type:'spki',format:'der'}))!==policy.attestorPin))throw Error('ATTESTOR_PIN');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE intent_v43_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE intent_v43_records(sequence INTEGER PRIMARY KEY,intent TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE intent_v43_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),intent TEXT NOT NULL,token TEXT NOT NULL);');db.prepare('INSERT INTO intent_v43_identity VALUES(1,?)').run(identity);if(cancellable)db.exec('CREATE TABLE intent_v46_cancellations(revision INTEGER PRIMARY KEY,sequence INTEGER NOT NULL,intent TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL)');},true);
 if(db.prepare('SELECT identity FROM intent_v43_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function paths(){if(fileId(path)!==journalId||sources.some((p,n)=>fileId(p)!==ids[n]))throw Error('SOURCE_REPLACED');}
 function verifyFinality(prior,text){
 if(prior.sequence===0){if(text!==null)throw Error('UNEXPECTED_FINALITY');return {head:attestationGenesis,evidence:null};}
 const cert=parse(text,32768),last=prior.lastIntent,r=last?.r;
 if(!cert||Object.keys(cert).sort().join(',')!=='evidenceText,head,previous,receiptText'||cert.previous!==prior.finalityHead||!hex(cert.head)||!r)throw Error('FINALITY_CONTEXT');
 const e=parse(cert.evidenceText,16384),receipt=parse(cert.receiptText,4096);
 if(!e||Object.keys(e).sort().join(',')!=='custodyHead,custodyIdentity,custodyRevision,epoch,expectedHead,governanceIdentity,head,identity,permitDigest,previous,receiptDigest,sequence,token,transitionDigest'||e.identity!==identity||e.sequence!==prior.sequence||e.head!==prior.head||e.previous!==last.previous||e.token!==last.token||e.expectedHead!==r.expectedHead||e.epoch!==r.epoch||e.custodyIdentity!==r.custodyIdentity||e.custodyRevision!==r.custodyRevision||e.custodyHead!==r.custodyHead||e.governanceIdentity!==r.governanceIdentity||e.transitionDigest!==hash(r.transitionText)||e.receiptDigest!==hash(r.receiptText)||!hex(e.permitDigest))throw Error('FINALITY_EVIDENCE');
 const digest=hash(cert.evidenceText);
 if(!receipt||Object.keys(receipt).sort().join(',')!=='evidenceDigest,signature'||receipt.evidenceDigest!==digest||typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))throw Error('FINALITY_RECEIPT');
 const payload=JSON.stringify(['PALACO-CITADEL-INDEPENDENT-EXECUTION-ATTESTATION-V44',attestationIdentity,policy.attestorPin,e.sequence,cert.previous,digest,e.expectedHead,e.permitDigest]);
 const sig=Buffer.from(receipt.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==receipt.signature||!verify('sha256',Buffer.from(payload),{key:attestor,dsaEncoding:'ieee-p1363'},sig)||hash(JSON.stringify([payload,receipt.signature]))!==cert.head)throw Error('FINALITY_SIGNATURE');
 return {head:cert.head,evidence:e};
 }
 function liveFinality(prior,text){
 const f=verifyFinality(prior,text);
 if(f.evidence){
 const i=prior.lastIntent;
 if(observe(i)!=='APPLIED')throw Error('FINALITY_SOURCE_CONFLICT');
 const j=openThresholdRecoveryGovernance(leftPath,c.governanceConfig,false,true);
 try{const p=j.recoverWriterPermit(i.r.epoch,i.r.expectedHead);
 if(p.state!=='VERIFIED_WRITER_PERMIT_EVIDENCE_ONLY'||p.permitDigest!==f.evidence.permitDigest||!matchesPermit(i,p.permitText))throw Error('FINALITY_PERMIT_CONFLICT');
 }finally{j.close();}
 }
 return f;
 }
 function intent(prior,text){
 const r=parse(text,512*1024);
 if(!r||Object.keys(r).sort().join(',')!==(dual?(cancellable?'cancellationHead,custodyHead,custodyIdentity,custodyRevision,epoch,expectedHead,finalityText,governanceIdentity,previous,receiptText,transitionText':'custodyHead,custodyIdentity,custodyRevision,epoch,expectedHead,finalityText,governanceIdentity,previous,receiptText,transitionText'):'custodyHead,custodyIdentity,custodyRevision,epoch,expectedHead,governanceIdentity,previous,receiptText,transitionText')||!Number.isSafeInteger(r.custodyRevision)||r.custodyRevision<1||r.custodyRevision>100||!Number.isSafeInteger(r.epoch)||r.epoch<1||r.epoch>100||![r.custodyHead,r.custodyIdentity,r.expectedHead,r.governanceIdentity,r.previous].every(hex)||r.expectedHead===r.previous||prior.sequence>=100)throw Error('INTENT_CONTEXT');
 parse(r.transitionText);parse(r.receiptText,16384);
 if(cancellable&&r.cancellationHead!==prior.cancellationHead)throw Error('CANCELLATION_FLOOR');
 if(prior.last&&(r.governanceIdentity!==prior.last.governanceIdentity||r.custodyIdentity!==prior.last.custodyIdentity||r.epoch!==prior.last.epoch+1||r.custodyRevision<=prior.last.custodyRevision||r.previous!==prior.last.expectedHead))throw Error('INTENT_CONTINUITY');
 const finalityHead=dual?verifyFinality(prior,r.finalityText).head:null;
 const sequence=prior.sequence+1,token=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-V43',identity,sequence,prior.head,hash(text)]));
 const head=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-RECONCILED-V43',token,r.expectedHead]));
 return {r,sequence,token,head,text,previous:prior.head,finalityHead};
 }
 function cancellationPayload(i){return JSON.stringify(['PALACO-CITADEL-PERMIT-CANCELLATION-V46',i.r.governanceIdentity,i.r.epoch-1,i.r.previous,i.token,policy.writerPin,policy.coWriterPin,policy.attestorPin]);}
 function checkSignature(key,payload,s){
 if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))throw Error('CANCELLATION_SIGNATURE');
 const b=Buffer.from(s,'base64url');
 if(b.length!==64||b.toString('base64url')!==s||!verify('sha256',Buffer.from(payload),{key,dsaEncoding:'ieee-p1363'},b))throw Error('CANCELLATION_SIGNATURE');
 }
 function cancellation(i,text,previous,revision){
 const r=parse(text,4096);
 if(!r||Object.keys(r).sort().join(',')!=='attestorSignature,coSignature,epoch,governanceHead,governanceIdentity,intentToken,signature'||r.intentToken!==i.token||r.epoch!==i.r.epoch-1||r.governanceHead!==i.r.previous||r.governanceIdentity!==i.r.governanceIdentity)throw Error('CANCELLATION_CONTEXT');
 const payload=cancellationPayload(i);
 checkSignature(createPublicKey(policy.writerPem),JSON.stringify(['PALACO-CITADEL-CANCEL-PRIMARY-V46',payload]),r.signature);
 checkSignature(createPublicKey(policy.coWriterPem),JSON.stringify(['PALACO-CITADEL-CANCEL-SECONDARY-V46',payload]),r.coSignature);
 checkSignature(attestor,JSON.stringify(['PALACO-CITADEL-CANCEL-ATTESTOR-V46',payload]),r.attestorSignature);
 return hash(JSON.stringify(['PALACO-CITADEL-CANCELLED-INTENT-V46',identity,revision,previous,i.token,hash(text)]));
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM intent_v43_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,last:null,lastIntent:null,finalityHead:attestationGenesis,cancellationHead:cancelGenesis},bytes=0,pending=null;
 const cancelled=[],revocations=cancellable?db.prepare('SELECT * FROM intent_v46_cancellations ORDER BY revision LIMIT 101').all():[];
 if(revocations.length>100)throw Error('CANCELLATION_LIMIT');
 let cursor=0;
 function applyCancellations(){
 while(cursor<revocations.length&&revocations[cursor].sequence===prior.sequence+1){
 const row=revocations[cursor],i=intent(prior,row.intent),next=cancellation(i,row.receipt,prior.cancellationHead,cursor+1);
 if(row.revision!==cursor+1||row.head!==next||cancelled.some(x=>x.token===i.token))throw Error('CANCELLATION_CHAIN');
 if((bytes+=Buffer.byteLength(row.intent)+Buffer.byteLength(row.receipt))>32*1024*1024)throw Error('LEDGER_LIMIT');
 cancelled.push({token:i.token,receiptText:row.receipt,governanceIdentity:i.r.governanceIdentity});
 prior={...prior,cancellationHead:next};cursor++;
 }
 }
 for(const row of db.prepare('SELECT * FROM intent_v43_records ORDER BY sequence').iterate()){
 applyCancellations();
 if((bytes+=Buffer.byteLength(row.intent))>32*1024*1024)throw Error('LEDGER_LIMIT');
 const i=intent(prior,row.intent);if(row.sequence!==i.sequence||row.head!==i.head||cancelled.some(x=>x.token===i.token))throw Error('LEDGER_CONFLICT');
 prior={sequence:i.sequence,head:i.head,last:i.r,lastIntent:i,finalityHead:i.finalityHead,cancellationHead:prior.cancellationHead};
 }
 applyCancellations();if(cursor!==revocations.length)throw Error('CANCELLATION_ORDER');
 const ps=db.prepare('SELECT * FROM intent_v43_pending LIMIT 2').all();if(ps.length>1)throw Error('PENDING_CARDINALITY');
 if(ps.length){pending=intent(prior,ps[0].intent);if(ps[0].singleton!==1||ps[0].token!==pending.token||bytes+Buffer.byteLength(pending.text)>32*1024*1024||cancelled.some(x=>x.token===pending.token))throw Error('PENDING_CONFLICT');}
 return {prior,pending,bytes,cancelled};
 }
 function current(sequence,head,token){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||(s.pending?.token??null)!==token)throw Error('EXTERNAL_FLOOR');return s;}
 function describe(i){return {sequence:i.sequence,previous:i.previous,token:i.token,expectedHead:i.r.expectedHead,epoch:i.r.epoch,custodyRevision:i.r.custodyRevision,custodyHead:i.r.custodyHead,identity,authorization:'DENY'};}
 function checkpoint(revision,head,fn){
 paths();const j=openWitnessSuccessionCustody(custodyPath,custodyConfig);
 try{const x=j.inspect(revision,head);if(x.state!=='VERIFIED_WITNESS_CUSTODY_EVIDENCE_ONLY'||x.manifest?.comparison?.kind!=='EQUAL')throw Error('EQUAL_CHECKPOINT_REQUIRED');return fn(j,x);}finally{j.close();}
 }
 function sourceArgs(x){return [leftPath,x.manifest.left.epoch,x.manifest.left.head,rightPath,x.manifest.right.epoch,x.manifest.right.head];}
 function stage(sequence,head,token,revision,custodyHead,transitionText,receiptText,finalityText=null,cancellationHead=null){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token);
 if(cancellable&&cancellationHead!==s.prior.cancellationHead||!cancellable&&cancellationHead!==null)throw Error('CANCELLATION_FLOOR');
 if(dual)liveFinality(s.prior,finalityText);else if(finalityText!==null)throw Error('UNEXPECTED_FINALITY');
 const r=checkpoint(revision,custodyHead,(j,x)=>{
 const p=j.previewGovernance(revision,custodyHead,transitionText,receiptText,...sourceArgs(x));
 if(p.state!=='VERIFIED_GATED_TRANSITION_INTENT_EVIDENCE_ONLY')throw Error('INTENT_UNVERIFIED');
 return {custodyHead,custodyIdentity:p.custodyIdentity,custodyRevision:revision,epoch:p.epoch,expectedHead:p.expectedHead,governanceIdentity:p.identity,previous:p.previous,receiptText,transitionText};
 });
 if(dual)r.finalityText=finalityText;
 if(cancellable){r.cancellationHead=cancellationHead;verifyCancelled(s.cancelled,r.epoch-1,r.previous);}
 const i=intent(s.prior,JSON.stringify(r));
 if(s.pending){if(s.pending.token!==i.token)throw Error('PENDING_CONFLICT');return {state:'STAGED_GOVERNANCE_INTENT_EVIDENCE_ONLY',...describe(s.pending)};}
 if(s.bytes+Buffer.byteLength(i.text)>32*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO intent_v43_pending VALUES(1,?,?)').run(i.text,i.token);
 return {state:'STAGED_GOVERNANCE_INTENT_EVIDENCE_ONLY',...describe(i)};
 },true);}catch{return deny('STAGE_FAILURE');}}
 function verifyCancelled(list,epoch,head){
 paths();
 for(const path of [leftPath,rightPath]){
 const j=openThresholdRecoveryGovernance(path,c.governanceConfig,false,true);
 try{for(const r of list){const x=j.recoverPermitRevocation(epoch,head,r.token);
 if(x.state!=='VERIFIED_PERMIT_REVOCATION_EVIDENCE_ONLY'||x.identity!==r.governanceIdentity||x.receiptText!==r.receiptText)throw Error('REVOCATION_SOURCE_CONFLICT');}
 }finally{j.close();}
 }
 }
 function prepareCancellation(sequence,head,token,cancellationHead){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!cancellable||!i||cancellationHead!==s.prior.cancellationHead||observe(i)!=='UNAPPLIED'||s.cancelled.length>=100)throw Error('CANCELLATION_NOT_SAFE');
 verifyCancelled(s.cancelled,i.r.epoch-1,i.r.previous);
 const p=cancellationPayload(i);
 return {state:'PREPARED_INTENT_CANCELLATION_EVIDENCE_ONLY',...describe(i),governanceIdentity:i.r.governanceIdentity,governanceHead:i.r.previous,governanceEpoch:i.r.epoch-1,cancellationHead,primaryPayload:JSON.stringify(['PALACO-CITADEL-CANCEL-PRIMARY-V46',p]),secondaryPayload:JSON.stringify(['PALACO-CITADEL-CANCEL-SECONDARY-V46',p]),attestorPayload:JSON.stringify(['PALACO-CITADEL-CANCEL-ATTESTOR-V46',p])};
 });}catch{return deny('CANCELLATION_PREPARE_FAILURE');}}
 function cancel(sequence,head,token,cancellationHead,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;
 if(!cancellable||!i||cancellationHead!==s.prior.cancellationHead||observe(i)!=='UNAPPLIED'||s.cancelled.length>=100)throw Error('CANCELLATION_NOT_SAFE');
 const revision=s.cancelled.length+1,next=cancellation(i,receiptText,cancellationHead,revision),epoch=i.r.epoch-1,previous=i.r.previous;
 if(s.bytes+Buffer.byteLength(receiptText)>32*1024*1024)throw Error('LEDGER_LIMIT');
 verifyCancelled(s.cancelled,epoch,previous);
 for(const path of [leftPath,rightPath]){
 const j=openThresholdRecoveryGovernance(path,c.governanceConfig);
 try{const r=j.revokePermit(epoch,previous,receiptText);
 if(r.state!=='COMMITTED_PERMIT_REVOCATION_EVIDENCE_ONLY'||r.identity!==i.r.governanceIdentity||r.intentToken!==i.token||r.receiptDigest!==hash(receiptText))throw Error('REVOCATION_UNVERIFIED');
 }finally{j.close();}
 }
 verifyCancelled([...s.cancelled,{token:i.token,receiptText,governanceIdentity:i.r.governanceIdentity}],epoch,previous);
 db.prepare('INSERT INTO intent_v46_cancellations VALUES(?,?,?,?,?)').run(revision,i.sequence,i.text,receiptText,next);
 db.prepare('DELETE FROM intent_v43_pending WHERE singleton=1').run();
 return {state:'COMMITTED_INTENT_CANCELLATION_EVIDENCE_ONLY',sequence,head,token:i.token,pendingToken:null,cancellationRevision:revision,cancellationHead:next,identity,authorization:'DENY'};
 },true);}catch{return deny('CANCELLATION_FAILURE');}}
 function matchesPermit(i,text){try{
 const p=parse(text,permitLimit);return p?.intentToken===i.token&&p.custodyIdentity===i.r.custodyIdentity&&p.custodyRevision===i.r.custodyRevision&&p.custodyHead===i.r.custodyHead&&(!anchored||anchorIntent(i,p.anchorCertificate));
 }catch{return false;}}
 function permitPayload(i){const r=i.r;return JSON.stringify(['PALACO-CITADEL-EXCLUSIVE-WRITER-PERMIT-V44',r.governanceIdentity,policy.writerPin,r.epoch,r.previous,r.expectedHead,hash(r.transitionText),hash(r.receiptText),r.custodyIdentity,r.custodyRevision,r.custodyHead,i.token]);}
 function anchorIntent(i,text){
 const cert=readPortableRevocationAnchor(text,policy.anchorKeys),m=cert.manifest,r=i.r;
 if(m.intentIdentity!==identity||m.intentSequence!==i.sequence-1||m.intentHead!==i.previous||m.cancellationHead!==r.cancellationHead||m.custodyIdentity!==r.custodyIdentity||m.custodyRevision!==r.custodyRevision||m.custodyHead!==r.custodyHead||m.governanceIdentity!==r.governanceIdentity||m.governanceHead!==r.previous||m.epoch!==r.epoch-1)throw Error('ANCHOR_INTENT_CONFLICT');
 return cert;
 }
 function liveAnchor(i,text){
 const cert=anchorIntent(i,text);
 paths();for(const path of [leftPath,rightPath]){
 const j=openThresholdRecoveryGovernance(path,c.governanceConfig,false,true);
 try{const r=j.verifyAnchorForWrite(i.r.epoch-1,i.r.previous,text);if(r.state!=='VERIFIED_SOURCE_ANCHOR_EVIDENCE_ONLY'||r.certificateDigest!==cert.certificateDigest)throw Error('ANCHOR_SOURCE_CONFLICT');}finally{j.close();}
 }return cert;
 }
 function scopeFor(i,certificate){const r=i.r;return executionFreshnessScope(r.governanceIdentity,r.epoch,r.previous,r.expectedHead,hash(r.transitionText),hash(r.receiptText),i.token,certificate);}
 function prepareFreshnessScope(sequence,head,token,anchorCertificate){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!fresh||!i||observe(i)!=='UNAPPLIED')throw Error('PENDING_REQUIRED');
 verifyCancelled(s.cancelled,i.r.epoch-1,i.r.previous);liveAnchor(i,anchorCertificate);
 return {state:'PREPARED_EXECUTION_FRESHNESS_SCOPE_EVIDENCE_ONLY',...describe(i),scope:scopeFor(i,anchorCertificate)};
 });}catch{return deny('FRESHNESS_SCOPE_FAILURE');}}
 function liveRecovery(i,bundleText){
 paths();let previous=null;
 for(const path of [leftPath,rightPath]){
 const j=openThresholdRecoveryGovernance(path,c.governanceConfig,false,true);
 try{const x=j.verifyRecoveryForWrite(i.r.epoch-1,i.r.previous,bundleText);
 if(x.state!=='VERIFIED_SOURCE_RECOVERY_PREFLIGHT_EVIDENCE_ONLY'||previous&&JSON.stringify(x)!==JSON.stringify(previous))throw Error('RECOVERY_SOURCE_CONFLICT');previous=x;
 }finally{j.close();}
 }return previous;
 }
 function prepareRecoveryWitnessChallenge(sequence,head,token,anchorCertificate,freshnessProof,recoveryBundle){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!witnessed||!i||observe(i)!=='UNAPPLIED')throw Error('PENDING_REQUIRED');
 liveAnchor(i,anchorCertificate);readExecutionFreshness(freshnessProof,policy,i.r.governanceIdentity,anchorCertificate,scopeFor(i,anchorCertificate));liveRecovery(i,recoveryBundle);
 const scope=scopeFor(i,anchorCertificate);
 return {state:'PREPARED_RECOVERY_EXECUTION_CHALLENGE_EVIDENCE_ONLY',...describe(i),scope,nonce:recoveryExecutionNonce(scope,freshnessProof,recoveryBundle)};
 });}catch{return deny('RECOVERY_CHALLENGE_FAILURE');}}
 function liveExternalAnchor(i,historyText,bundleText,witnessProof){
 paths();let previous=null;
 for(const path of [leftPath,rightPath]){
 const j=openThresholdRecoveryGovernance(path,c.governanceConfig,false,true);
 try{const x=j.verifyExternalAnchorForWrite(i.r.epoch-1,i.r.previous,historyText,bundleText,witnessProof);
 if(x.state!=='VERIFIED_SOURCE_EXTERNAL_ANCHOR_PREFLIGHT_EVIDENCE_ONLY'||previous&&JSON.stringify(x)!==JSON.stringify(previous))throw Error('EXTERNAL_SOURCE_CONFLICT');previous=x;
 }finally{j.close();}
 }return previous;
 }
 function prepareWriterPermit(sequence,head,token,anchorCertificate=null,freshnessProof=null,recoveryBundle=null,recoveryWitnessProof=null,externalAnchorHistory=null){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(policy===null||!i||observe(i)!=='UNAPPLIED')throw Error('PENDING_REQUIRED');
 const r=i.r;if(cancellable)verifyCancelled(s.cancelled,r.epoch-1,r.previous);checkpoint(r.custodyRevision,r.custodyHead,(j,x)=>{
 const p=j.previewGovernance(r.custodyRevision,r.custodyHead,r.transitionText,r.receiptText,...sourceArgs(x));
 if(p.state!=='VERIFIED_GATED_TRANSITION_INTENT_EVIDENCE_ONLY'||p.expectedHead!==r.expectedHead||p.identity!==r.governanceIdentity||p.custodyIdentity!==r.custodyIdentity)throw Error('INTENT_CONFLICT');
 });
 if(anchored)liveAnchor(i,anchorCertificate);else if(anchorCertificate!==null)throw Error('UNEXPECTED_ANCHOR_CERTIFICATE');
 if(fresh)readExecutionFreshness(freshnessProof,policy,r.governanceIdentity,anchorCertificate,scopeFor(i,anchorCertificate));else if(freshnessProof!==null)throw Error('UNEXPECTED_FRESHNESS_PROOF');
 if(recovery)liveRecovery(i,recoveryBundle);else if(recoveryBundle!==null)throw Error('UNEXPECTED_RECOVERY_BUNDLE');
 if(witnessed)readRecoveryExecutionWitness(c.governanceConfig,recoveryWitnessProof,recoveryBundle,scopeFor(i,anchorCertificate),freshnessProof);else if(recoveryWitnessProof!==null)throw Error('UNEXPECTED_RECOVERY_WITNESS_PROOF');
 if(external)liveExternalAnchor(i,externalAnchorHistory,recoveryBundle,recoveryWitnessProof);else if(externalAnchorHistory!==null)throw Error('UNEXPECTED_EXTERNAL_ANCHOR');
 const payload=permitPayload(i);
 const joint=dual?JSON.stringify(['PALACO-CITADEL-DUAL-WRITER-PERMIT-V45',policy.coWriterPin,payload]):null;
 const anchoredPayload=anchored?JSON.stringify(['PALACO-CITADEL-ANCHORED-WRITER-PERMIT-V48',joint,hash(anchorCertificate)]):joint;
 const freshPayload=fresh?JSON.stringify(['PALACO-CITADEL-FRESH-WRITER-PERMIT-V51',anchoredPayload,hash(freshnessProof)]):anchoredPayload;
 const recoveryPayload=recovery?JSON.stringify(['PALACO-CITADEL-RECOVERY-WRITER-PERMIT-V56',freshPayload,hash(recoveryBundle)]):freshPayload;
 const witnessedPayload=witnessed?JSON.stringify(['PALACO-CITADEL-WITNESSED-RECOVERY-WRITER-PERMIT-V59',recoveryPayload,hash(recoveryWitnessProof)]):recoveryPayload;
 const signed=external?JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-WRITER-PERMIT-V64',witnessedPayload,hash(externalAnchorHistory)]):witnessedPayload;
 return {state:'PREPARED_EXCLUSIVE_WRITER_PERMIT_EVIDENCE_ONLY',...describe(i),custodyIdentity:r.custodyIdentity,writerPin:policy.writerPin,permitPayload:dual?JSON.stringify(['PALACO-CITADEL-PRIMARY-WRITER-V45',signed]):payload,...(dual?{coWriterPin:policy.coWriterPin,coPermitPayload:JSON.stringify(['PALACO-CITADEL-SECONDARY-WRITER-V45',signed])}:{})};
 });}catch{return deny('PERMIT_PREPARE_FAILURE');}}
 function verified(path,epoch,head,i){
 const j=openThresholdRecoveryGovernance(path,c.governanceConfig,false,true);
 try{
 const x=j.exportVerifiedHistory(epoch,head);
 if(x.state!=='VERIFIED_GOVERNANCE_SIGNATURE_HISTORY_EVIDENCE_ONLY'||x.identity!==i.r.governanceIdentity)return false;
 if(epoch===i.r.epoch){
 const entry=x.entries.at(-1);
 if(entry?.previous!==i.r.previous||entry?.transitionDigest!==hash(i.r.transitionText)||entry?.head!==i.r.expectedHead)return false;
 if(policy!==null){const p=j.recoverWriterPermit(epoch,head);if(p.state!=='VERIFIED_WRITER_PERMIT_EVIDENCE_ONLY'||!matchesPermit(i,p.permitText))return false;}
 return true;
 }
 return epoch===i.r.epoch-1&&head===i.r.previous;
 }finally{j.close();}
 }
 function observe(i){
 paths();const {epoch,expectedHead,previous}=i.r;
 const leftDone=verified(leftPath,epoch,expectedHead,i),leftOld=!leftDone&&verified(leftPath,epoch-1,previous,i);
 const rightDone=verified(rightPath,epoch,expectedHead,i),rightOld=!rightDone&&verified(rightPath,epoch-1,previous,i);
 if(leftDone&&(rightDone||rightOld))return 'APPLIED';
 if(leftOld&&rightOld)return 'UNAPPLIED';
 return 'CONFLICT';
 }
 function finish(i){
 if(observe(i)!=='APPLIED')throw Error('APPLIED_HEAD_UNVERIFIED');
 db.prepare('INSERT INTO intent_v43_records VALUES(?,?,?)').run(i.sequence,i.text,i.head);
 db.prepare('DELETE FROM intent_v43_pending WHERE singleton=1').run();
 return {state:'RECONCILED_GOVERNANCE_INTENT_EVIDENCE_ONLY',...describe(i),head:i.head,pendingToken:null,requiresNewComparison:true};
 }
 function reconcile(sequence,head,token){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)return deny('PENDING_REQUIRED');
 const status=observe(i);if(status!=='APPLIED')return deny(status==='UNAPPLIED'?'INTENT_NOT_APPLIED':'SOURCE_CONFLICT');
 return finish(i);
 },true);}catch{return deny('RECONCILIATION_FAILURE');}}
 function execute(sequence,head,token,envelopeText=null,keyHex=null,writerPermit=null){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)return deny('PENDING_REQUIRED');
 const status=observe(i);if(status==='APPLIED')return finish(i);if(status!=='UNAPPLIED')return deny('SOURCE_CONFLICT');
 const r=i.r;
 if(cancellable)verifyCancelled(s.cancelled,r.epoch-1,r.previous);
 if(policy!==null&&!matchesPermit(i,writerPermit)||policy===null&&writerPermit!==null)return deny('WRITER_PERMIT_REQUIRED');
 if(anchored){const p=parse(writerPermit,permitLimit);liveAnchor(i,p.anchorCertificate);if(fresh)readExecutionFreshness(p.freshnessProof,policy,r.governanceIdentity,p.anchorCertificate,scopeFor(i,p.anchorCertificate));}
 if(recovery){const p=parse(writerPermit,permitLimit);liveRecovery(i,p.recoveryBundle);if(witnessed)readRecoveryExecutionWitness(c.governanceConfig,p.recoveryWitnessProof,p.recoveryBundle,scopeFor(i,p.anchorCertificate),p.freshnessProof);if(external)liveExternalAnchor(i,p.externalAnchorHistory,p.recoveryBundle,p.recoveryWitnessProof);}
 const result=checkpoint(r.custodyRevision,r.custodyHead,(j,x)=>{
 if(x.identity!==r.custodyIdentity)throw Error('CUSTODY_IDENTITY');
 const p=j.previewGovernance(r.custodyRevision,r.custodyHead,r.transitionText,r.receiptText,...sourceArgs(x));
 if(p.state!=='VERIFIED_GATED_TRANSITION_INTENT_EVIDENCE_ONLY'||p.expectedHead!==r.expectedHead||p.previous!==r.previous||p.epoch!==r.epoch||p.identity!==r.governanceIdentity)throw Error('INTENT_CONFLICT');
 return j.commitGovernanceWithPermit(r.custodyRevision,r.custodyHead,r.transitionText,r.receiptText,envelopeText,keyHex,writerPermit,...sourceArgs(x));
 });
 if(result.head!==r.expectedHead||result.epoch!==r.epoch)return deny('GOVERNANCE_WRITE_UNVERIFIED');
 return finish(i);
 },true);}catch{return deny('EXECUTION_FAILURE');}}
 function inspect(sequence,head,token){try{gate();return tx(()=>{
 const s=current(sequence,head,token);return {state:'VERIFIED_GOVERNANCE_INTENT_JOURNAL_EVIDENCE_ONLY',sequence,head,pending:s.pending?describe(s.pending):null,...(cancellable?{cancellationHead:s.prior.cancellationHead,cancellationRevision:s.cancelled.length}:{}),identity,authorization:'DENY'};
 });}catch{return deny('INSPECT_FAILURE');}}
 function exportReconciledExecution(sequence,head){try{gate();return tx(()=>{
 const s=current(sequence,head,null);if(policy===null||sequence<1||!s.prior.last)throw Error('POLICY_OR_RECORD');
 const r=s.prior.last,i=s.prior.lastIntent;
 if(i.head!==head||observe(i)!=='APPLIED')throw Error('APPLIED_HEAD_UNVERIFIED');
 const j=openThresholdRecoveryGovernance(leftPath,c.governanceConfig,false,true);
 try{
 const p=j.recoverWriterPermit(r.epoch,r.expectedHead);
 if(p.state!=='VERIFIED_WRITER_PERMIT_EVIDENCE_ONLY'||!matchesPermit(i,p.permitText))throw Error('PERMIT_CONFLICT');
 return {state:'VERIFIED_RECONCILED_EXECUTION_EVIDENCE_ONLY',...describe(i),head,governanceIdentity:r.governanceIdentity,custodyIdentity:r.custodyIdentity,transitionDigest:hash(r.transitionText),receiptDigest:hash(r.receiptText),permitDigest:p.permitDigest,writerPin:policy.writerPin,attestorPin:policy.attestorPin,authorization:'DENY'};
 }finally{j.close();}
 });}catch{return deny('EXECUTION_EXPORT_FAILURE');}}
 function exportCancellationHistory(sequence,head,cancellationHead){try{gate();return tx(()=>{
 const s=current(sequence,head,null);
 if(!cancellable||s.prior.cancellationHead!==cancellationHead)throw Error('CANCELLATION_FLOOR');
 return {state:'VERIFIED_CANCELLATION_HISTORY_EVIDENCE_ONLY',identity,sequence,head,cancellationHead,cancellationRevision:s.cancelled.length,cancellations:s.cancelled.map(r=>({...r})).sort((a,b)=>a.token<b.token?-1:a.token>b.token?1:0),authorization:'DENY'};
 });}catch{return deny('CANCELLATION_EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,...(cancellable?{cancellationGenesis:cancelGenesis}:{}),stage,execute,reconcile,inspect,prepareWriterPermit,prepareFreshnessScope,prepareRecoveryWitnessChallenge,exportReconciledExecution,prepareCancellation,cancel,exportCancellationHistory,close:()=>db.close()});
}
