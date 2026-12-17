// v31 CI-only publication intent and receipt journal. No external network or authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {verifyPortableQuarantine} from './registry-pin-portable-quarantine-evidence-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_BYTES=32*1024*1024,MAX_RECORDS=100;
function parse(t,max=262144){if(typeof t!=='string'||Buffer.byteLength(t)>max)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function pin(pem){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
export function openPublicationJournal(path,configText,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||(initialize&&readOnly))throw Error('READ_ONLY_MODE');
 gate();
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),v=parse(c.portableConfig),t=parse(v.trustText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,c.publisherPin];
 if(![t.identity,...pins,v.initialFloorHead,c.journalHead,c.incidentDigest].every(hex)||new Set(pins).size!==13||!Number.isSafeInteger(c.journalRevision)||c.journalRevision<0||c.journalRevision>1000||!Number.isSafeInteger(v.initialFloorEpoch)||v.initialFloorEpoch<1||pin(c.publisherPem)!==c.publisherPin)throw Error('TRUST_CONFLICT');
 const key=createPublicKey(c.publisherPem);
 const journalIdentity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-IDENTITY-V29',t.identity,...pins.slice(0,11),v.initialFloorEpoch,v.initialFloorHead]));
 const identity=hash(JSON.stringify(['PALACO-CITADEL-PUBLICATION-IDENTITY-V31',journalIdentity,v.quarantineWitnessPin,c.publisherPin,c.journalRevision,c.journalHead,c.incidentDigest]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-PUBLICATION-GENESIS-V31',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');
 if(initialize&&existsSync(path))throw Error('JOURNAL_ALREADY_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE publication_v31_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE publication_v31_records(sequence INTEGER PRIMARY KEY CHECK(sequence>0),request_id TEXT NOT NULL UNIQUE,bundle TEXT NOT NULL,checkpoint TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE publication_v31_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),request_id TEXT NOT NULL,bundle TEXT NOT NULL,checkpoint TEXT NOT NULL,sequence INTEGER NOT NULL,previous TEXT NOT NULL,digest TEXT NOT NULL);');db.prepare('INSERT INTO publication_v31_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM publication_v31_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function intent(prior,requestId,bundle,checkpoint){
 if(!hex(requestId)||prior.sequence>=MAX_RECORDS||typeof bundle!=='string'||typeof checkpoint!=='string'||Buffer.byteLength(bundle)>9*1024*1024||Buffer.byteLength(checkpoint)>262144)throw Error('INTENT_LIMIT');
 const proof=verifyPortableQuarantine(bundle,checkpoint,c.portableConfig,c.journalRevision,c.journalHead,c.incidentDigest);
 if(proof.state!=='VERIFIED_PORTABLE_QUARANTINE_EVIDENCE_ONLY'||proof.identity!==journalIdentity)throw Error('PORTABLE_EVIDENCE_UNVERIFIED');
 const sequence=prior.sequence+1,previous=prior.head,bundleDigest=proof.bundleDigest,checkpointDigest=hash(checkpoint);
 const digest=hash(JSON.stringify(['PALACO-CITADEL-PUBLICATION-INTENT-V31',identity,sequence,previous,requestId,bundleDigest,checkpointDigest]));
 return {sequence,previous,requestId,digest,bundleDigest,checkpointDigest};
 }
 function payload(i){return JSON.stringify(['PALACO-CITADEL-PUBLICATION-RECEIPT-V31',identity,c.publisherPin,i.sequence,i.previous,i.requestId,i.digest,i.bundleDigest,i.checkpointDigest,c.incidentDigest]);}
 function receipt(i,text){
 const r=parse(text),p=payload(i);
 if(!r||Object.keys(r).sort().join(',')!=='intentDigest,signature'||r.intentDigest!==i.digest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RECEIPT_CONTEXT');
 const s=Buffer.from(r.signature,'base64url');
 if(s.length!==64||s.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},s))throw Error('RECEIPT_SIGNATURE');
 return hash(JSON.stringify([p,r.signature]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM publication_v31_identity LIMIT 2').all();
 if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis},bytes=0;const members=new Map();
 for(const r of db.prepare('SELECT * FROM publication_v31_records ORDER BY sequence').iterate()){
 if(prior.sequence>=MAX_RECORDS||members.has(r.request_id)||(bytes+=Buffer.byteLength(r.bundle)+Buffer.byteLength(r.checkpoint)+Buffer.byteLength(r.receipt))>MAX_BYTES)throw Error('LEDGER_LIMIT');
 const i=intent(prior,r.request_id,r.bundle,r.checkpoint),head=receipt(i,r.receipt);
 if(r.sequence!==i.sequence||r.head!==head)throw Error('LEDGER_CONFLICT');
 prior={sequence:i.sequence,head};members.set(i.requestId,{...i,head,receiptText:r.receipt});
 }
 const rows=db.prepare('SELECT * FROM publication_v31_pending LIMIT 2').all();
 if(rows.length>1)throw Error('PENDING_CARDINALITY');
 let pending=null;
 if(rows.length){
 const r=rows[0];if(r.singleton!==1||members.has(r.request_id)||bytes+Buffer.byteLength(r.bundle)+Buffer.byteLength(r.checkpoint)+262144>MAX_BYTES)throw Error('PENDING_CONFLICT');
 const i=intent(prior,r.request_id,r.bundle,r.checkpoint);
 if(r.sequence!==i.sequence||r.previous!==i.previous||r.digest!==i.digest)throw Error('PENDING_CONFLICT');
 pending={...i,bundle:r.bundle,checkpoint:r.checkpoint};
 }
 return {prior,members,bytes,pending};
 }
 function current(sequence,head){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head)throw Error('EXTERNAL_FLOOR_CONFLICT');return s;}
 function describe(i){return {sequence:i.sequence,previous:i.previous,requestId:i.requestId,intentDigest:i.digest,bundleDigest:i.bundleDigest,checkpointDigest:i.checkpointDigest,receiptPayload:payload(i),identity,authorization:'DENY'};}
 function inspect(sequence,head,expectedPending){
 try{gate();return tx(()=>{const s=current(sequence,head);if(expectedPending!==(s.pending?.digest??null))return deny('PENDING_FLOOR_CONFLICT');return {state:'VERIFIED_PUBLICATION_JOURNAL_EVIDENCE_ONLY',...s.prior,pendingDigest:s.pending?.digest??null,identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}
 }
 function stage(sequence,head,expectedPending,requestId,bundle,checkpoint){
 if(readOnly)return deny('READ_ONLY_MODE');
 try{gate();return tx(()=>{
 const s=current(sequence,head);
 if(expectedPending!==(s.pending?.digest??null))return deny('PENDING_FLOOR_CONFLICT');
 if(s.members.has(requestId))return deny('REQUEST_ALREADY_COMMITTED');
 const i=intent(s.prior,requestId,bundle,checkpoint);
 if(s.pending){if(s.pending.digest!==i.digest)return deny('PENDING_EXISTS');return {state:'STAGED_PUBLICATION_EVIDENCE_ONLY',...describe(i)};}
 if(s.bytes+Buffer.byteLength(bundle)+Buffer.byteLength(checkpoint)+262144>MAX_BYTES)return deny('LEDGER_LIMIT');
 db.prepare('INSERT INTO publication_v31_pending VALUES(1,?,?,?,?,?,?)').run(i.requestId,bundle,checkpoint,i.sequence,i.previous,i.digest);
 return {state:'STAGED_PUBLICATION_EVIDENCE_ONLY',...describe(i)};
 },true);}catch{return deny('STAGE_FAILURE');}
 }
 function finalize(sequence,head,expectedPending,receiptText){
 if(readOnly)return deny('READ_ONLY_MODE');
 try{gate();return tx(()=>{
 const s=current(sequence,head),i=s.pending;
 if(!i||!hex(expectedPending)||i.digest!==expectedPending)return deny('PENDING_FLOOR_CONFLICT');
 const nextHead=receipt(i,receiptText);
 if(s.bytes+Buffer.byteLength(i.bundle)+Buffer.byteLength(i.checkpoint)+Buffer.byteLength(receiptText)>MAX_BYTES)return deny('LEDGER_LIMIT');
 db.prepare('INSERT INTO publication_v31_records VALUES(?,?,?,?,?,?)').run(i.sequence,i.requestId,i.bundle,i.checkpoint,receiptText,nextHead);
 db.prepare('DELETE FROM publication_v31_pending WHERE singleton=1').run();
 return {state:'COMMITTED_PUBLICATION_RECEIPT_EVIDENCE_ONLY',...describe(i),head:nextHead,pendingDigest:null};
 },true);}catch{return deny('FINALIZE_FAILURE');}
 }
 function recover(sequence,head,expectedPending,requestId){
 try{gate();return tx(()=>{
 const s=current(sequence,head);
 if(expectedPending!==(s.pending?.digest??null))return deny('PENDING_FLOOR_CONFLICT');
 if(s.pending?.requestId===requestId)return {state:'RECOVERED_PENDING_PUBLICATION_EVIDENCE_ONLY',...describe(s.pending)};
 const r=s.members.get(requestId);if(!r)return deny('REQUEST_UNKNOWN');
 return {state:'RECOVERED_PUBLICATION_RECEIPT_EVIDENCE_ONLY',...describe(r),head:r.head,receiptText:r.receiptText};
 });}catch{return deny('RECOVERY_FAILURE');}
 }
 return Object.freeze({identity,genesis,inspect,stage,finalize,recover,close:()=>db.close()});
}
