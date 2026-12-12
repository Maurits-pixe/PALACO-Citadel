// v34 CI-only transport attempt custody. No external publication or authorization.
import {createHash,createPublicKey,verify,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {retrieveAuthenticatedReadback,verifyReadbackWire} from './registry-pin-authenticated-readback-https-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_RESULT=16*1024*1024,MAX_TOTAL=64*1024*1024,MAX_RECORDS=100;
const failures=new Set(['HTTP_STATUS','HTTP_CONTENT_POLICY','WIRE_LIMIT','TRUNCATED_RESPONSE','RESPONSE_FAILURE','RESPONSE_SCHEMA','SPKI_PIN_CONFLICT','HTTPS_FAILURE','DEADLINE_EXCEEDED','TRANSPORT_POLICY','INTERRUPTED','CAPTURE_LIMIT']);
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(t,max=262144){if(typeof t!=='string'||Buffer.byteLength(t)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(t);}
function pin(pem){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function validateResult(text){
 const r=parse(text,MAX_RESULT);
 if(r?.kind==='FAILURE'){
 if(Object.keys(r).sort().join(',')!=='kind,reason'||!failures.has(r.reason))throw Error('FAILURE_CONTEXT');
 }else if(r?.kind==='RESPONSE'){
 if(Object.keys(r).sort().join(',')!=='kind,wireDigest,wireText'||verifyReadbackWire(r.wireText,r.wireDigest).state!=='VERIFIED_READBACK_WIRE_EVIDENCE_ONLY')throw Error('RESPONSE_CONTEXT');
 }else throw Error('RESULT_CONTEXT');
 return r;
}
export function openTransportIncidentJournal(path,configText,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('READ_ONLY_MODE');
 gate();
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),a=parse(c.availabilityConfig),p=parse(a.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText),i=parse(c.challengeText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,a.readerPin,c.observerPin];
 if(!pins.every(hex)||new Set(pins).size!==15||pin(c.observerPem)!==c.observerPin||!Number.isSafeInteger(i.sequence)||i.sequence<1||i.sequence>1000||![i.previous,i.challenge,i.pendingDigest,i.targetDigest,i.identity].every(hex))throw Error('TRUST_CONFLICT');
 if(i.identity!==hash(JSON.stringify(['PALACO-CITADEL-AVAILABILITY-IDENTITY-V32',i.targetDigest,a.readerPin]))||i.pendingDigest!==hash(JSON.stringify(['PALACO-CITADEL-READBACK-CHALLENGE-V32',i.identity,i.sequence,i.previous,i.challenge,i.targetDigest])))throw Error('CHALLENGE_CONTEXT');
 parse(c.transportConfig);
 const transportDigest=hash(c.transportConfig),key=createPublicKey(c.observerPem);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-TRANSPORT-INCIDENT-IDENTITY-V34',i.identity,i.pendingDigest,transportDigest,c.observerPin,...pins]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-TRANSPORT-INCIDENT-GENESIS-V34',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');
 if(initialize&&existsSync(path))throw Error('JOURNAL_ALREADY_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE transport_v34_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE transport_v34_records(sequence INTEGER PRIMARY KEY CHECK(sequence>0),nonce TEXT UNIQUE NOT NULL,result TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE transport_v34_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sequence INTEGER NOT NULL,previous TEXT NOT NULL,nonce TEXT NOT NULL,phase TEXT NOT NULL,result TEXT,token TEXT NOT NULL);');db.prepare('INSERT INTO transport_v34_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM transport_v34_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function attempt(prior,nonce,phase,resultText){
 if(prior.sequence>=MAX_RECORDS||!hex(nonce)||!['PREPARED','RUNNING','CAPTURED'].includes(phase))throw Error('ATTEMPT_CONTEXT');
 const sequence=prior.sequence+1,previous=prior.head,attemptId=hash(JSON.stringify(['PALACO-CITADEL-TRANSPORT-ATTEMPT-V34',identity,sequence,previous,nonce,i.pendingDigest]));
 if(phase==='CAPTURED')validateResult(resultText);else if(resultText!==null)throw Error('ATTEMPT_RESULT');
 const resultDigest=resultText===null?null:hash(resultText),token=hash(JSON.stringify(['PALACO-CITADEL-TRANSPORT-STATE-V34',attemptId,phase,resultDigest]));
 return {sequence,previous,nonce,attemptId,phase,resultText,resultDigest,token};
 }
 function payload(a){return JSON.stringify(['PALACO-CITADEL-TRANSPORT-RECEIPT-V34',identity,c.observerPin,a.sequence,a.previous,a.attemptId,i.pendingDigest,transportDigest,a.resultDigest]);}
 function receipt(a,text){
 const r=parse(text,4096),p=payload(a);
 if(!r||Object.keys(r).sort().join(',')!=='resultDigest,signature'||r.resultDigest!==a.resultDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RECEIPT_CONTEXT');
 const s=Buffer.from(r.signature,'base64url');
 if(s.length!==64||s.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},s))throw Error('RECEIPT_SIGNATURE');
 return hash(JSON.stringify([p,r.signature]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM transport_v34_identity LIMIT 2').all();
 if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis},bytes=0,pending=null;const seen=new Set(),records=new Map();
 for(const r of db.prepare('SELECT * FROM transport_v34_records ORDER BY sequence').iterate()){
 if(seen.has(r.nonce)||(bytes+=Buffer.byteLength(r.result)+Buffer.byteLength(r.receipt))>MAX_TOTAL)throw Error('LEDGER_LIMIT_OR_REPLAY');
 const a=attempt(prior,r.nonce,'CAPTURED',r.result),head=receipt(a,r.receipt);
 if(r.sequence!==a.sequence||r.head!==head)throw Error('LEDGER_CONFLICT');
 prior={sequence:a.sequence,head};seen.add(r.nonce);records.set(a.attemptId,{...a,head,receiptText:r.receipt});
 }
 const rows=db.prepare('SELECT * FROM transport_v34_pending LIMIT 2').all();
 if(rows.length>1)throw Error('PENDING_CARDINALITY');
 if(rows.length){
 const r=rows[0];pending=attempt(prior,r.nonce,r.phase,r.result);
 if(r.singleton!==1||seen.has(r.nonce)||r.sequence!==pending.sequence||r.previous!==pending.previous||r.token!==pending.token||bytes+MAX_RESULT+4096>MAX_TOTAL)throw Error('PENDING_CONFLICT');
 }
 return {prior,bytes,pending,seen,records};
 }
 function current(sequence,head,token){
 const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||token!==(s.pending?.token??null))throw Error('EXTERNAL_FLOOR_CONFLICT');return s;
 }
 function describe(a){return {sequence:a.sequence,previous:a.previous,attemptId:a.attemptId,phase:a.phase,token:a.token,resultText:a.resultText,resultDigest:a.resultDigest,receiptPayload:a.phase==='CAPTURED'?payload(a):null,identity,authorization:'DENY'};}
 function update(a){db.prepare('UPDATE transport_v34_pending SET phase=?,result=?,token=? WHERE singleton=1').run(a.phase,a.resultText,a.token);}
 function inspect(sequence,head,token){try{gate();return tx(()=>{const s=current(sequence,head,token);return {state:'VERIFIED_TRANSPORT_JOURNAL_EVIDENCE_ONLY',...s.prior,pending:s.pending?describe(s.pending):null,identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}}
 function prepare(sequence,head,token){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token);
 if(s.pending)return {state:'PREPARED_TRANSPORT_EVIDENCE_ONLY',...describe(s.pending)};
 if(s.bytes+MAX_RESULT+4096>MAX_TOTAL)return deny('LEDGER_LIMIT');
 const nonce=randomBytes(32).toString('hex');if(s.seen.has(nonce))throw Error('NONCE_REUSE');
 const a=attempt(s.prior,nonce,'PREPARED',null);
 db.prepare('INSERT INTO transport_v34_pending VALUES(1,?,?,?,?,?,?)').run(a.sequence,a.previous,a.nonce,a.phase,a.resultText,a.token);
 return {state:'PREPARED_TRANSPORT_EVIDENCE_ONLY',...describe(a)};
 },true);}catch{return deny('PREPARE_FAILURE');}}
 async function run(sequence,head,token,availabilityJournal){
 if(readOnly)return deny('READ_ONLY_MODE');
 let running;
 try{
 gate();running=tx(()=>{
 const s=current(sequence,head,token),a=s.pending;if(a?.phase!=='PREPARED')throw Error('PREPARED_REQUIRED');
 const x=availabilityJournal.stage(i.sequence-1,i.previous,i.pendingDigest);
 if(x.state!=='STAGED_READBACK_EVIDENCE_ONLY'||['sequence','previous','challenge','pendingDigest','targetDigest','identity'].some(k=>x[k]!==i[k]))throw Error('CHALLENGE_UNVERIFIED');
 const next=attempt(s.prior,a.nonce,'RUNNING',null);update(next);return next;
 },true);
 const r=await retrieveAuthenticatedReadback(c.transportConfig,i);
 let text=JSON.stringify(r.state==='AUTHENTICATED_READBACK_TRANSPORT_EVIDENCE_ONLY'?{kind:'RESPONSE',wireText:r.wireText,wireDigest:r.wireDigest}:{kind:'FAILURE',reason:failures.has(r.reason)?r.reason:'HTTPS_FAILURE'});
 if(Buffer.byteLength(text)>MAX_RESULT)text=JSON.stringify({kind:'FAILURE',reason:'CAPTURE_LIMIT'});
 gate();return tx(()=>{
 const s=current(sequence,head,running.token),a=attempt(s.prior,running.nonce,'CAPTURED',text);update(a);
 return {state:'CAPTURED_TRANSPORT_EVIDENCE_ONLY',...describe(a)};
 },true);
 }catch{return deny('ATTEMPT_FAILURE');}
 }
 function interrupt(sequence,head,token){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token);if(s.pending?.phase!=='RUNNING')return deny('RUNNING_REQUIRED');
 const a=attempt(s.prior,s.pending.nonce,'CAPTURED',JSON.stringify({kind:'FAILURE',reason:'INTERRUPTED'}));update(a);return {state:'CAPTURED_TRANSPORT_EVIDENCE_ONLY',...describe(a)};
 },true);}catch{return deny('INTERRUPT_FAILURE');}}
 function seal(sequence,head,token,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),a=s.pending;if(a?.phase!=='CAPTURED')return deny('CAPTURE_REQUIRED');
 const next=receipt(a,receiptText);
 db.prepare('INSERT INTO transport_v34_records VALUES(?,?,?,?,?)').run(a.sequence,a.nonce,a.resultText,receiptText,next);
 db.prepare('DELETE FROM transport_v34_pending WHERE singleton=1').run();
 return {state:'COMMITTED_TRANSPORT_RECEIPT_EVIDENCE_ONLY',...describe(a),head:next,pendingToken:null,receiptText};
 },true);}catch{return deny('SEAL_FAILURE');}}
 // Recovery discovery is read-only and requires the retained attempt id. Its returned phase
 // is local evidence, not proof that an external copy has not been rolled back.
 function recover(sequence,head,attemptId){try{gate();return tx(()=>{
 const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||!hex(attemptId))throw Error('EXTERNAL_FLOOR_CONFLICT');
 if(s.pending?.attemptId===attemptId)return {state:'RECOVERED_PENDING_TRANSPORT_EVIDENCE_ONLY',...describe(s.pending)};
 const a=s.records.get(attemptId);if(!a)return deny('ATTEMPT_UNKNOWN');
 return {state:'RECOVERED_TRANSPORT_RECEIPT_EVIDENCE_ONLY',...describe(a),head:a.head,receiptText:a.receiptText};
 });}catch{return deny('RECOVERY_FAILURE');}}
 function readSealed(sequence,head,attemptId){try{gate();return tx(()=>{const s=current(sequence,head,null),a=s.records.get(attemptId);if(!a)return deny('ATTEMPT_UNKNOWN');return {state:'VERIFIED_SEALED_TRANSPORT_EVIDENCE_ONLY',...describe(a),head:a.head,receiptText:a.receiptText,challengeText:c.challengeText,transportDigest};});}catch{return deny('SEALED_READ_FAILURE');}}
 function exportVerifiedHistory(sequence,head){try{gate();return tx(()=>{
 const s=current(sequence,head,null);
 const entries=Array.from(s.records.values(),a=>({sequence:a.sequence,previous:a.previous,nonce:a.nonce,attemptId:a.attemptId,head:a.head,resultDigest:a.resultDigest,receiptDigest:hash(a.receiptText)}));
 const terminal=Array.from(s.records.values()).at(-1);
 return {state:'VERIFIED_TRANSPORT_HISTORY_EVIDENCE_ONLY',identity,genesis,sequence,head,entries,terminal:terminal?{...describe(terminal),head:terminal.head,receiptText:terminal.receiptText}:null,authorization:'DENY'};
 });}catch{return deny('HISTORY_EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,inspect,prepare,run,interrupt,seal,recover,readSealed,exportVerifiedHistory,close:()=>db.close()});
}
