// v32 CI-only independent signed readback observations. Never authorizes execution.
import {createHash,createPublicKey,verify,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openPublicationJournal} from './registry-pin-publication-receipt-journal-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_RECORDS=1000,MAX_RESPONSE=4096;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(t,max=262144){if(typeof t!=='string'||Buffer.byteLength(t)>max)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(pem){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function sameFile(a,b){const x=statSync(a),y=statSync(b);return x.dev===y.dev&&x.ino===y.ino;}
export function openAvailabilityJournal(path,publicationPath,configText,initialize=false){
 gate();
 if([path,publicationPath].some(x=>typeof x!=='string'||!x||x===':memory:')||path===publicationPath)throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),p=parse(c.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,c.readerPin];
 if(![...pins,c.publicationHead,c.requestId].every(hex)||new Set(pins).size!==14||pin(c.readerPem)!==c.readerPin||!Number.isSafeInteger(c.publicationSequence)||c.publicationSequence<1||c.publicationSequence>100)throw Error('TRUST_CONFLICT');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');
 if(initialize&&existsSync(path))throw Error('JOURNAL_ALREADY_EXISTS');
 if(existsSync(path)&&sameFile(path,publicationPath))throw Error('SOURCE_ALIAS');
 const key=createPublicKey(c.readerPem);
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
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-AVAILABILITY-GENESIS-V32',identity]));
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE availability_v32_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE availability_v32_records(sequence INTEGER PRIMARY KEY CHECK(sequence>0),challenge TEXT UNIQUE NOT NULL,response TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE availability_v32_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sequence INTEGER NOT NULL,previous TEXT NOT NULL,challenge TEXT NOT NULL,digest TEXT NOT NULL);');db.prepare('INSERT INTO availability_v32_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM availability_v32_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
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
 function scan(){
 const ids=db.prepare('SELECT * FROM availability_v32_identity LIMIT 2').all();
 if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,status:null},pending=null;const seen=new Set();
 for(const r of db.prepare('SELECT * FROM availability_v32_records ORDER BY sequence').iterate()){
 if(prior.sequence>=MAX_RECORDS||seen.has(r.challenge))throw Error('LEDGER_LIMIT_OR_REPLAY');
 const i=challenge(prior,r.challenge),next=response(i,r.response);
 if(r.sequence!==i.sequence||r.head!==next.head)throw Error('LEDGER_CONFLICT');
 prior={sequence:i.sequence,...next};seen.add(i.nonce);
 }
 const rows=db.prepare('SELECT * FROM availability_v32_pending LIMIT 2').all();
 if(rows.length>1)throw Error('PENDING_CARDINALITY');
 if(rows.length){const r=rows[0];pending=challenge(prior,r.challenge);if(r.singleton!==1||seen.has(r.challenge)||r.sequence!==pending.sequence||r.previous!==pending.previous||r.digest!==pending.digest)throw Error('PENDING_CONFLICT');}
 return {prior,pending,seen};
 }
 function current(sequence,head,pendingDigest){
 const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||pendingDigest!==(s.pending?.digest??null))throw Error('EXTERNAL_FLOOR_CONFLICT');return s;
 }
 function describe(i){return {sequence:i.sequence,previous:i.previous,challenge:i.nonce,pendingDigest:i.digest,targetDigest,identity,authorization:'DENY'};}
 function inspect(sequence,head,pendingDigest){try{gate();return tx(()=>{const s=current(sequence,head,pendingDigest);return {state:'VERIFIED_AVAILABILITY_JOURNAL_EVIDENCE_ONLY',...s.prior,pending:s.pending?describe(s.pending):null,identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}}
 function stage(sequence,head,pendingDigest){try{gate();return tx(()=>{
 recheckTarget();const s=current(sequence,head,pendingDigest);if(s.pending)return {state:'STAGED_READBACK_EVIDENCE_ONLY',...describe(s.pending)};
 const nonce=randomBytes(32).toString('hex');if(s.seen.has(nonce))throw Error('NONCE_REUSE');
 const i=challenge(s.prior,nonce);
 db.prepare('INSERT INTO availability_v32_pending VALUES(1,?,?,?,?)').run(i.sequence,i.previous,i.nonce,i.digest);
 return {state:'STAGED_READBACK_EVIDENCE_ONLY',...describe(i)};
 },true);}catch{return deny('STAGE_FAILURE');}}
 function finalize(sequence,head,pendingDigest,responseText,bundle,checkpoint,receiptText){try{gate();return tx(()=>{
 recheckTarget();const s=current(sequence,head,pendingDigest),i=s.pending;if(!i)return deny('PENDING_REQUIRED');
 // Actual supplied transport bytes must agree with the signed readback digests.
 const observed=[bundle,checkpoint,receiptText].map((x,n)=>{if(x===null)return null;if(typeof x!=='string'||Buffer.byteLength(x)>(n===0?9*1024*1024:262144))throw Error('READBACK_LIMIT');return hash(x);});
 const r=response(i,responseText);
 if(r.status!==classify(observed)||JSON.stringify(r.observed)!==JSON.stringify(observed))return deny('READBACK_BYTES_CONFLICT');
 db.prepare('INSERT INTO availability_v32_records VALUES(?,?,?,?)').run(i.sequence,i.nonce,responseText,r.head);
 db.prepare('DELETE FROM availability_v32_pending WHERE singleton=1').run();
 return {state:'COMMITTED_READBACK_EVIDENCE_ONLY',sequence:i.sequence,head:r.head,status:r.status,observed:r.observed,pendingDigest:null,identity,authorization:'DENY'};
 },true);}catch{return deny('FINALIZE_FAILURE');}}
 return Object.freeze({identity,genesis,inspect,stage,finalize,close:()=>db.close()});
}
