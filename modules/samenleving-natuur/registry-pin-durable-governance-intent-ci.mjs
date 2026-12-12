// v43 CI-only durable governance intent and exact-head crash reconciliation.
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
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
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE intent_v43_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE intent_v43_records(sequence INTEGER PRIMARY KEY,intent TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE intent_v43_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),intent TEXT NOT NULL,token TEXT NOT NULL);');db.prepare('INSERT INTO intent_v43_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM intent_v43_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function paths(){if(fileId(path)!==journalId||sources.some((p,n)=>fileId(p)!==ids[n]))throw Error('SOURCE_REPLACED');}
 function intent(prior,text){
 const r=parse(text,512*1024);
 if(!r||Object.keys(r).sort().join(',')!=='custodyHead,custodyIdentity,custodyRevision,epoch,expectedHead,governanceIdentity,previous,receiptText,transitionText'||!Number.isSafeInteger(r.custodyRevision)||r.custodyRevision<1||r.custodyRevision>100||!Number.isSafeInteger(r.epoch)||r.epoch<1||r.epoch>100||![r.custodyHead,r.custodyIdentity,r.expectedHead,r.governanceIdentity,r.previous].every(hex)||r.expectedHead===r.previous||prior.sequence>=100)throw Error('INTENT_CONTEXT');
 parse(r.transitionText);parse(r.receiptText,16384);
 if(prior.last&&(r.governanceIdentity!==prior.last.governanceIdentity||r.custodyIdentity!==prior.last.custodyIdentity||r.epoch!==prior.last.epoch+1||r.custodyRevision<=prior.last.custodyRevision||r.previous!==prior.last.expectedHead))throw Error('INTENT_CONTINUITY');
 const sequence=prior.sequence+1,token=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-V43',identity,sequence,prior.head,hash(text)]));
 const head=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-RECONCILED-V43',token,r.expectedHead]));
 return {r,sequence,token,head,text,previous:prior.head};
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM intent_v43_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,last:null},bytes=0,pending=null;
 for(const row of db.prepare('SELECT * FROM intent_v43_records ORDER BY sequence').iterate()){
 if((bytes+=Buffer.byteLength(row.intent))>32*1024*1024)throw Error('LEDGER_LIMIT');
 const i=intent(prior,row.intent);if(row.sequence!==i.sequence||row.head!==i.head)throw Error('LEDGER_CONFLICT');
 prior={sequence:i.sequence,head:i.head,last:i.r};
 }
 const ps=db.prepare('SELECT * FROM intent_v43_pending LIMIT 2').all();if(ps.length>1)throw Error('PENDING_CARDINALITY');
 if(ps.length){pending=intent(prior,ps[0].intent);if(ps[0].singleton!==1||ps[0].token!==pending.token||bytes+Buffer.byteLength(pending.text)>32*1024*1024)throw Error('PENDING_CONFLICT');}
 return {prior,pending,bytes};
 }
 function current(sequence,head,token){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||(s.pending?.token??null)!==token)throw Error('EXTERNAL_FLOOR');return s;}
 function describe(i){return {sequence:i.sequence,previous:i.previous,token:i.token,expectedHead:i.r.expectedHead,epoch:i.r.epoch,custodyRevision:i.r.custodyRevision,custodyHead:i.r.custodyHead,identity,authorization:'DENY'};}
 function checkpoint(revision,head,fn){
 paths();const j=openWitnessSuccessionCustody(custodyPath,custodyConfig);
 try{const x=j.inspect(revision,head);if(x.state!=='VERIFIED_WITNESS_CUSTODY_EVIDENCE_ONLY'||x.manifest?.comparison?.kind!=='EQUAL')throw Error('EQUAL_CHECKPOINT_REQUIRED');return fn(j,x);}finally{j.close();}
 }
 function sourceArgs(x){return [leftPath,x.manifest.left.epoch,x.manifest.left.head,rightPath,x.manifest.right.epoch,x.manifest.right.head];}
 function stage(sequence,head,token,revision,custodyHead,transitionText,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token);
 const r=checkpoint(revision,custodyHead,(j,x)=>{
 const p=j.previewGovernance(revision,custodyHead,transitionText,receiptText,...sourceArgs(x));
 if(p.state!=='VERIFIED_GATED_TRANSITION_INTENT_EVIDENCE_ONLY')throw Error('INTENT_UNVERIFIED');
 return {custodyHead,custodyIdentity:p.custodyIdentity,custodyRevision:revision,epoch:p.epoch,expectedHead:p.expectedHead,governanceIdentity:p.identity,previous:p.previous,receiptText,transitionText};
 });
 const i=intent(s.prior,JSON.stringify(r));
 if(s.pending){if(s.pending.token!==i.token)throw Error('PENDING_CONFLICT');return {state:'STAGED_GOVERNANCE_INTENT_EVIDENCE_ONLY',...describe(s.pending)};}
 if(s.bytes+Buffer.byteLength(i.text)>32*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO intent_v43_pending VALUES(1,?,?)').run(i.text,i.token);
 return {state:'STAGED_GOVERNANCE_INTENT_EVIDENCE_ONLY',...describe(i)};
 },true);}catch{return deny('STAGE_FAILURE');}}
 function matchesPermit(i,text){try{
 const p=parse(text,4096);return p?.intentToken===i.token&&p.custodyIdentity===i.r.custodyIdentity&&p.custodyRevision===i.r.custodyRevision&&p.custodyHead===i.r.custodyHead;
 }catch{return false;}}
 function permitPayload(i){const r=i.r;return JSON.stringify(['PALACO-CITADEL-EXCLUSIVE-WRITER-PERMIT-V44',r.governanceIdentity,policy.writerPin,r.epoch,r.previous,r.expectedHead,hash(r.transitionText),hash(r.receiptText),r.custodyIdentity,r.custodyRevision,r.custodyHead,i.token]);}
 function prepareWriterPermit(sequence,head,token){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(policy===null||!i||observe(i)!=='UNAPPLIED')throw Error('PENDING_REQUIRED');
 const r=i.r;checkpoint(r.custodyRevision,r.custodyHead,(j,x)=>{
 const p=j.previewGovernance(r.custodyRevision,r.custodyHead,r.transitionText,r.receiptText,...sourceArgs(x));
 if(p.state!=='VERIFIED_GATED_TRANSITION_INTENT_EVIDENCE_ONLY'||p.expectedHead!==r.expectedHead||p.identity!==r.governanceIdentity||p.custodyIdentity!==r.custodyIdentity)throw Error('INTENT_CONFLICT');
 });
 return {state:'PREPARED_EXCLUSIVE_WRITER_PERMIT_EVIDENCE_ONLY',...describe(i),custodyIdentity:r.custodyIdentity,writerPin:policy.writerPin,permitPayload:permitPayload(i)};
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
 if(policy!==null&&!matchesPermit(i,writerPermit)||policy===null&&writerPermit!==null)return deny('WRITER_PERMIT_REQUIRED');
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
 const s=current(sequence,head,token);return {state:'VERIFIED_GOVERNANCE_INTENT_JOURNAL_EVIDENCE_ONLY',sequence,head,pending:s.pending?describe(s.pending):null,identity,authorization:'DENY'};
 });}catch{return deny('INSPECT_FAILURE');}}
 function exportReconciledExecution(sequence,head){try{gate();return tx(()=>{
 const s=current(sequence,head,null);if(policy===null||sequence<1||!s.prior.last)throw Error('POLICY_OR_RECORD');
 const row=db.prepare('SELECT intent FROM intent_v43_records WHERE sequence=?').get(sequence),r=s.prior.last;
 const prev=sequence===1?genesis:db.prepare('SELECT head FROM intent_v43_records WHERE sequence=?').get(sequence-1).head;
 const i=intent({sequence:sequence-1,head:prev,last:null},row.intent);
 if(i.head!==head||observe(i)!=='APPLIED')throw Error('APPLIED_HEAD_UNVERIFIED');
 const j=openThresholdRecoveryGovernance(leftPath,c.governanceConfig,false,true);
 try{
 const p=j.recoverWriterPermit(r.epoch,r.expectedHead);
 if(p.state!=='VERIFIED_WRITER_PERMIT_EVIDENCE_ONLY'||!matchesPermit(i,p.permitText))throw Error('PERMIT_CONFLICT');
 return {state:'VERIFIED_RECONCILED_EXECUTION_EVIDENCE_ONLY',...describe(i),head,governanceIdentity:r.governanceIdentity,custodyIdentity:r.custodyIdentity,transitionDigest:hash(r.transitionText),receiptDigest:hash(r.receiptText),permitDigest:p.permitDigest,writerPin:policy.writerPin,attestorPin:policy.attestorPin,authorization:'DENY'};
 }finally{j.close();}
 });}catch{return deny('EXECUTION_EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,stage,execute,reconcile,inspect,prepareWriterPermit,exportReconciledExecution,close:()=>db.close()});
}
