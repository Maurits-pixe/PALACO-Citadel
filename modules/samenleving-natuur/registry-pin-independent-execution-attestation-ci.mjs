// v44 CI-only independent execution attestation over fenced, reconciled governance.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openGovernanceIntentJournal} from './registry-pin-durable-governance-intent-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function fileId(path){if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
export function openExecutionAttestationJournal(path,intentPath,custodyPath,leftPath,rightPath,custodyConfig,initialize=false){
 gate();const c=parse(custodyConfig),g=parse(c.governanceConfig),p=g.writerPolicy;
 if(!p||![p.writerPin,p.attestorPin].every(hex)||p.writerPin===p.attestorPin)throw Error('WRITER_POLICY_REQUIRED');
 const key=createPublicKey(p.attestorPem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==p.attestorPin)throw Error('ATTESTOR_PIN');
 const sources=[intentPath,custodyPath,leftPath,rightPath],ids=sources.map(fileId);
 if(new Set(ids).size!==4||typeof path!=='string'||!path||path===':memory:'||existsSync(path)&&ids.includes(fileId(path)))throw Error('SOURCE_ALIAS');
 const intentIdentity=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-IDENTITY-V43',hash(custodyConfig)])),intentGenesis=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-GENESIS-V43',intentIdentity]));
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXECUTION-ATTESTATION-IDENTITY-V44',intentIdentity,p.writerPin,p.attestorPin]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-EXECUTION-ATTESTATION-GENESIS-V44',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE attestation_v44_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE attestation_v44_records(sequence INTEGER PRIMARY KEY,evidence TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO attestation_v44_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM attestation_v44_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function describe(prior,e){
 if(!e||Object.keys(e).sort().join(',')!=='custodyHead,custodyIdentity,custodyRevision,epoch,expectedHead,governanceIdentity,head,identity,permitDigest,previous,receiptDigest,sequence,token,transitionDigest'||prior.sequence>=100||e.sequence!==prior.sequence+1||e.identity!==intentIdentity||![e.custodyHead,e.custodyIdentity,e.expectedHead,e.governanceIdentity,e.head,e.previous,e.permitDigest,e.receiptDigest,e.token,e.transitionDigest].every(hex)||!Number.isSafeInteger(e.epoch)||e.epoch<1||e.epoch>100||!Number.isSafeInteger(e.custodyRevision)||e.custodyRevision<1||e.custodyRevision>100)throw Error('EVIDENCE_CONTEXT');
 if(e.previous!==(prior.evidence?.head??intentGenesis)||prior.evidence&&(e.epoch!==prior.evidence.epoch+1||e.custodyRevision<=prior.evidence.custodyRevision||e.governanceIdentity!==prior.evidence.governanceIdentity||e.custodyIdentity!==prior.evidence.custodyIdentity))throw Error('EVIDENCE_CONTINUITY');
 const evidenceText=JSON.stringify(e),evidenceDigest=hash(evidenceText),sequence=e.sequence;
 const receiptPayload=JSON.stringify(['PALACO-CITADEL-INDEPENDENT-EXECUTION-ATTESTATION-V44',identity,p.attestorPin,sequence,prior.head,evidenceDigest,e.expectedHead,e.permitDigest]);
 return {sequence,previous:prior.head,evidenceText,evidenceDigest,receiptPayload,authorization:'DENY'};
 }
 function authenticate(i,text){
 const r=parse(text,4096);
 if(!r||Object.keys(r).sort().join(',')!=='evidenceDigest,signature'||r.evidenceDigest!==i.evidenceDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('ATTESTATION_CONTEXT');
 const s=Buffer.from(r.signature,'base64url');
 if(s.length!==64||s.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(i.receiptPayload),{key,dsaEncoding:'ieee-p1363'},s))throw Error('ATTESTATION_SIGNATURE');
 return hash(JSON.stringify([i.receiptPayload,r.signature]));
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM attestation_v44_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,evidence:null},bytes=0;
 for(const r of db.prepare('SELECT * FROM attestation_v44_records ORDER BY sequence').iterate()){
 if((bytes+=Buffer.byteLength(r.evidence)+Buffer.byteLength(r.receipt))>1024*1024)throw Error('LEDGER_LIMIT');
 const e=parse(r.evidence,16384),i=describe(prior,e),head=authenticate(i,r.receipt);
 if(r.sequence!==i.sequence||r.evidence!==i.evidenceText||r.head!==head)throw Error('LEDGER_CONFLICT');
 prior={sequence:i.sequence,head,evidence:e};
 }return {prior,bytes};
 }
 function current(sequence,head){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function live(prior,intentSequence,intentHead){
 if(fileId(path)!==journalId||sources.some((x,n)=>fileId(x)!==ids[n]))throw Error('SOURCE_REPLACED');
 const j=openGovernanceIntentJournal(intentPath,custodyPath,leftPath,rightPath,custodyConfig,false,true);
 try{
 const r=j.exportReconciledExecution(intentSequence,intentHead);
 if(r.state!=='VERIFIED_RECONCILED_EXECUTION_EVIDENCE_ONLY'||r.writerPin!==p.writerPin||r.attestorPin!==p.attestorPin)throw Error('EXECUTION_UNVERIFIED');
 const e={custodyHead:r.custodyHead,custodyIdentity:r.custodyIdentity,custodyRevision:r.custodyRevision,epoch:r.epoch,expectedHead:r.expectedHead,governanceIdentity:r.governanceIdentity,head:r.head,identity:r.identity,permitDigest:r.permitDigest,previous:r.previous,receiptDigest:r.receiptDigest,sequence:r.sequence,token:r.token,transitionDigest:r.transitionDigest};
 return describe(prior,e);
 }finally{j.close();}
 }
 function prepare(sequence,head,intentSequence,intentHead){try{gate();return tx(()=>({state:'PREPARED_EXECUTION_ATTESTATION_EVIDENCE_ONLY',...live(current(sequence,head).prior,intentSequence,intentHead),identity}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(sequence,head,intentSequence,intentHead,receiptText){try{gate();return tx(()=>{
 const s=current(sequence,head),i=live(s.prior,intentSequence,intentHead),next=authenticate(i,receiptText);
 if(s.bytes+Buffer.byteLength(i.evidenceText)+Buffer.byteLength(receiptText)>1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO attestation_v44_records VALUES(?,?,?,?)').run(i.sequence,i.evidenceText,receiptText,next);
 return {state:'COMMITTED_EXECUTION_ATTESTATION_EVIDENCE_ONLY',...i,head:next,identity};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(sequence,head){try{gate();return tx(()=>({state:'VERIFIED_EXECUTION_ATTESTATION_EVIDENCE_ONLY',...current(sequence,head).prior,identity,authorization:'DENY'}));}catch{return deny('INSPECT_FAILURE');}}
 function recoverFinalityCertificate(sequence,head){try{gate();return tx(()=>{
 const {prior}=current(sequence,head);if(sequence<1||!prior.evidence)throw Error('ATTESTATION_REQUIRED');
 const row=db.prepare('SELECT evidence,receipt FROM attestation_v44_records WHERE sequence=?').get(sequence);
 const previous=sequence===1?genesis:db.prepare('SELECT head FROM attestation_v44_records WHERE sequence=?').get(sequence-1).head;
 return {state:'VERIFIED_EXECUTION_FINALITY_CERTIFICATE_EVIDENCE_ONLY',sequence,head,identity,certificateText:JSON.stringify({evidenceText:row.evidence,head,previous,receiptText:row.receipt}),authorization:'DENY'};
 });}catch{return deny('CERTIFICATE_RECOVERY_FAILURE');}}
 return Object.freeze({identity,genesis,prepare,commit,inspect,recoverFinalityCertificate,close:()=>db.close()});
}
