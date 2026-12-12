// v35 CI-only sealed transport handoff. Separate journal; no direct finalization.
import {createHash,createPublicKey,verify,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openTransportIncidentJournal} from './registry-pin-transport-incident-journal-ci.mjs';
import {verifyReadbackWire} from './registry-pin-authenticated-readback-https-ci.mjs';
import {openPublicationJournal} from './registry-pin-publication-receipt-journal-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_RECORDS=1000,MAX_RESPONSE=4096;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(t,max=262144){if(typeof t!=='string'||Buffer.byteLength(t)>max)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(pem){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function sameFile(a,b){const x=statSync(a),y=statSync(b);return x.dev===y.dev&&x.ino===y.ino;}
export function openReadbackHandoffJournal(path,publicationPath,configText,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('READ_ONLY_MODE');
 gate();
 if([path,publicationPath].some(x=>typeof x!=='string'||!x||x===':memory:')||path===publicationPath)throw Error('DURABLE_PATH_REQUIRED');
 const policy=parse(configText),c=parse(policy.availabilityConfig),p=parse(c.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,c.readerPin,policy.observerPin];
 if(![...pins,c.publicationHead,c.requestId].every(hex)||new Set(pins).size!==15||pin(c.readerPem)!==c.readerPin||pin(policy.observerPem)!==policy.observerPin||!Number.isSafeInteger(c.publicationSequence)||c.publicationSequence<1||c.publicationSequence>100)throw Error('TRUST_CONFLICT');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');
 if(initialize&&existsSync(path))throw Error('JOURNAL_ALREADY_EXISTS');
 if(existsSync(path)&&sameFile(path,publicationPath))throw Error('SOURCE_ALIAS');
 const key=createPublicKey(c.readerPem),observer=createPublicKey(policy.observerPem);
 parse(policy.transportConfig);const transportDigest=hash(policy.transportConfig);
 function readTarget(){
 const source=openPublicationJournal(publicationPath,c.publicationConfig,false,true);
 try{
 const r=source.recover(c.publicationSequence,c.publicationHead,null,c.requestId);
 if(r.state!=='RECOVERED_PUBLICATION_RECEIPT_EVIDENCE_ONLY'||r.identity!==source.identity||![r.head,r.bundleDigest,r.checkpointDigest,r.intentDigest].every(hex))throw Error('PUBLICATION_UNVERIFIED');
 return {publicationIdentity:r.identity,publicationSequence:r.sequence,receiptHead:r.head,requestId:r.requestId,intentDigest:r.intentDigest,expected:[r.bundleDigest,r.checkpointDigest,hash(r.receiptText)]};
 }finally{source.close();}
 }
 function digestTarget(target){return hash(JSON.stringify(['PALACO-CITADEL-READBACK-TARGET-V32',target.publicationIdentity,c.publicationSequence,c.publicationHead,target.publicationSequence,target.receiptHead,target.requestId,target.intentDigest,...target.expected]));}
 const target=readTarget(),targetDigest=digestTarget(target);
 function recheckTarget(){if(sameFile(path,publicationPath)||digestTarget(readTarget())!==targetDigest)throw Error('PUBLICATION_TARGET_CHANGED');}
 const identity=hash(JSON.stringify(['PALACO-CITADEL-AVAILABILITY-IDENTITY-V32',targetDigest,c.readerPin]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-HANDOFF-GENESIS-V35',identity,policy.observerPin,transportDigest]));
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE handoff_v35_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL,genesis TEXT NOT NULL); CREATE TABLE handoff_v35_records(sequence INTEGER PRIMARY KEY CHECK(sequence>0),challenge TEXT UNIQUE NOT NULL,response TEXT NOT NULL,link TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE handoff_v35_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sequence INTEGER NOT NULL,previous TEXT NOT NULL,challenge TEXT NOT NULL,digest TEXT NOT NULL);');db.prepare('INSERT INTO handoff_v35_identity VALUES(1,?,?)').run(identity,genesis);},true);
 if(db.prepare('SELECT genesis FROM handoff_v35_identity WHERE singleton=1').get()?.genesis!==genesis)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function challenge(prior,nonce){
 if(prior.sequence>=MAX_RECORDS||!hex(nonce))throw Error('CHALLENGE_LIMIT');
 const sequence=prior.sequence+1,previous=prior.head,digest=hash(JSON.stringify(['PALACO-CITADEL-READBACK-CHALLENGE-V32',identity,sequence,previous,nonce,targetDigest]));
 return {sequence,previous,nonce,digest};
 }
 function classify(observed){
 if(!Array.isArray(observed)||observed.length!==3||!observed.every(x=>x===null||hex(x)))throw Error('OBSERVED_DIGESTS');
 if(observed.every(x=>x===null))return 'MISSING';
 return observed.every((x,i)=>x===target.expected[i])?'MATCH':'MISMATCH';
 }
 function payload(i,status,observed){return JSON.stringify(['PALACO-CITADEL-READBACK-OBSERVATION-V32',identity,c.readerPin,i.sequence,i.previous,i.nonce,i.digest,targetDigest,status,...observed]);}
 function response(i,text){
 const r=parse(text,MAX_RESPONSE);
 if(!r||Object.keys(r).sort().join(',')!=='challengeDigest,observed,signature,status'||r.challengeDigest!==i.digest||r.status!==classify(r.observed)||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RESPONSE_CONTEXT');
 const s=Buffer.from(r.signature,'base64url'),p=payload(i,r.status,r.observed);
 if(s.length!==64||s.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},s))throw Error('RESPONSE_SIGNATURE');
 return {head:hash(JSON.stringify([p,r.signature])),status:r.status,observed:r.observed};
 }
 function verifiedLink(i,text,responseText){
 const l=parse(text,32*1024*1024);
 if(!l||Object.keys(l).sort().join(',')!=='attemptId,head,identity,previous,receiptText,resultText,sequence'||!Number.isSafeInteger(l.sequence)||l.sequence<1||l.sequence>100||![l.attemptId,l.head,l.identity,l.previous].every(hex))throw Error('LINK_CONTEXT');
 const expectedIdentity=hash(JSON.stringify(['PALACO-CITADEL-TRANSPORT-INCIDENT-IDENTITY-V34',identity,i.digest,transportDigest,policy.observerPin,...pins]));
 if(l.identity!==expectedIdentity)throw Error('TRANSPORT_IDENTITY');
 const result=parse(l.resultText,16*1024*1024),r=parse(l.receiptText,4096),resultDigest=hash(l.resultText);
 if(result.kind!=='RESPONSE'||Object.keys(result).sort().join(',')!=='kind,wireDigest,wireText'||!r||Object.keys(r).sort().join(',')!=='resultDigest,signature'||r.resultDigest!==resultDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('TRANSPORT_RECEIPT_CONTEXT');
 const message=JSON.stringify(['PALACO-CITADEL-TRANSPORT-RECEIPT-V34',l.identity,policy.observerPin,l.sequence,l.previous,l.attemptId,i.digest,transportDigest,resultDigest]),sig=Buffer.from(r.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(message),{key:observer,dsaEncoding:'ieee-p1363'},sig)||hash(JSON.stringify([message,r.signature]))!==l.head)throw Error('TRANSPORT_RECEIPT_SIGNATURE');
 const w=verifyReadbackWire(result.wireText,result.wireDigest);
 if(w.state!=='VERIFIED_READBACK_WIRE_EVIDENCE_ONLY'||w.responseText!==responseText)throw Error('WIRE_UNVERIFIED');
 const next=response(i,responseText),observed=[w.bundle,w.checkpoint,w.receiptText].map(x=>x===null?null:hash(x));
 if(JSON.stringify(next.observed)!==JSON.stringify(observed)||next.status!==classify(observed))throw Error('READBACK_BYTES_CONFLICT');
 return {...next,head:hash(JSON.stringify(['PALACO-CITADEL-SEALED-HANDOFF-V35',next.head,hash(text)])),transportHead:l.head};
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM handoff_v35_identity LIMIT 2').all();
 if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity||ids[0].genesis!==genesis)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,status:null},pending=null,bytes=0;const seen=new Set(),entries=[];
 for(const r of db.prepare('SELECT * FROM handoff_v35_records ORDER BY sequence').iterate()){
 if(prior.sequence>=MAX_RECORDS||seen.has(r.challenge)||(bytes+=Buffer.byteLength(r.link)+Buffer.byteLength(r.response))>64*1024*1024)throw Error('LEDGER_LIMIT_OR_REPLAY');
 const i=challenge(prior,r.challenge),next=verifiedLink(i,r.link,r.response);
 if(r.sequence!==i.sequence||r.head!==next.head)throw Error('LEDGER_CONFLICT');
 prior={sequence:i.sequence,...next};seen.add(i.nonce);entries.push({challengeText:JSON.stringify(describe(i)),linkText:r.link,head:r.head,status:next.status});
 }
 const rows=db.prepare('SELECT * FROM handoff_v35_pending LIMIT 2').all();
 if(rows.length>1)throw Error('PENDING_CARDINALITY');
 if(rows.length){const r=rows[0];pending=challenge(prior,r.challenge);if(r.singleton!==1||seen.has(r.challenge)||r.sequence!==pending.sequence||r.previous!==pending.previous||r.digest!==pending.digest)throw Error('PENDING_CONFLICT');}
 return {prior,pending,seen,bytes,entries};
 }
 function current(sequence,head,pendingDigest){
 const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||pendingDigest!==(s.pending?.digest??null))throw Error('EXTERNAL_FLOOR_CONFLICT');return s;
 }
 function describe(i){return {sequence:i.sequence,previous:i.previous,challenge:i.nonce,pendingDigest:i.digest,targetDigest,identity,authorization:'DENY'};}
 function inspect(sequence,head,pendingDigest){try{gate();return tx(()=>{const s=current(sequence,head,pendingDigest);return {state:'VERIFIED_AVAILABILITY_JOURNAL_EVIDENCE_ONLY',...s.prior,pending:s.pending?describe(s.pending):null,identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}}
 function stage(sequence,head,pendingDigest){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 recheckTarget();const s=current(sequence,head,pendingDigest);if(s.pending)return {state:'STAGED_READBACK_EVIDENCE_ONLY',...describe(s.pending)};
 const nonce=randomBytes(32).toString('hex');if(s.seen.has(nonce))throw Error('NONCE_REUSE');
 const i=challenge(s.prior,nonce);
 db.prepare('INSERT INTO handoff_v35_pending VALUES(1,?,?,?,?)').run(i.sequence,i.previous,i.nonce,i.digest);
 return {state:'STAGED_READBACK_EVIDENCE_ONLY',...describe(i)};
 },true);}catch{return deny('STAGE_FAILURE');}}
 function finalizeFromTransport(sequence,head,pendingDigest,transportPath,transportSequence,transportHead,attemptId){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 recheckTarget();const s=current(sequence,head,pendingDigest),i=s.pending;if(!i)return deny('PENDING_REQUIRED');
 if(sameFile(path,transportPath)||sameFile(publicationPath,transportPath))return deny('SOURCE_ALIAS');
 const config=JSON.stringify({availabilityConfig:policy.availabilityConfig,challengeText:JSON.stringify(describe(i)),transportConfig:policy.transportConfig,observerPem:policy.observerPem,observerPin:policy.observerPin});
 const journal=openTransportIncidentJournal(transportPath,config,false,true);
 let r;try{r=journal.readSealed(transportSequence,transportHead,attemptId);}finally{journal.close();}
 if(r.state!=='VERIFIED_SEALED_TRANSPORT_EVIDENCE_ONLY'||r.sequence!==transportSequence||r.head!==transportHead)return deny('TRANSPORT_UNVERIFIED');
 const result=parse(r.resultText,16*1024*1024);
 if(result.kind!=='RESPONSE')return deny('TRANSPORT_FAILURE');
 const w=verifyReadbackWire(result.wireText,result.wireDigest);
 if(w.state!=='VERIFIED_READBACK_WIRE_EVIDENCE_ONLY')return deny('WIRE_UNVERIFIED');
 const link=JSON.stringify({attemptId:r.attemptId,head:r.head,identity:r.identity,previous:r.previous,receiptText:r.receiptText,resultText:r.resultText,sequence:r.sequence});
 if(s.bytes+Buffer.byteLength(link)+Buffer.byteLength(w.responseText)>64*1024*1024)return deny('LEDGER_LIMIT');
 const next=verifiedLink(i,link,w.responseText);
 db.prepare('INSERT INTO handoff_v35_records VALUES(?,?,?,?,?)').run(i.sequence,i.nonce,w.responseText,link,next.head);
 db.prepare('DELETE FROM handoff_v35_pending WHERE singleton=1').run();
 return {state:'COMMITTED_SEALED_HANDOFF_EVIDENCE_ONLY',sequence:i.sequence,...next,pendingDigest:null,identity,authorization:'DENY'};
 },true);}catch{return deny('HANDOFF_FAILURE');}}
 function exportVerifiedHandoffs(sequence,head){try{gate();return tx(()=>{
 recheckTarget();const s=current(sequence,head,null);
 return {state:'VERIFIED_HANDOFF_HISTORY_EVIDENCE_ONLY',identity,genesis,sequence,head,entries:s.entries,authorization:'DENY'};
 });}catch{return deny('HISTORY_EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,inspect,stage,finalizeFromTransport,exportVerifiedHandoffs,close:()=>db.close()});
}
