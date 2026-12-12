// v38 CI-only authenticated archive encryption and independent recovery receipts.
import {createHash,createPublicKey,verify,randomBytes,hkdfSync,createCipheriv,createDecipheriv,timingSafeEqual} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {TextDecoder} from 'node:util';
import {verifyHistoricalArchive} from './registry-pin-portable-historical-archive-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_ARCHIVE=64*1024*1024,MAX_ENVELOPE=90*1024*1024,MAX_TOTAL=128*1024*1024;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(s);}
function utf8(b){return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b);}
function context(configText){
 const c=parse(configText),q=parse(c.archiveConfig),u=parse(q.custodyConfig),h=parse(u.handoffConfig),a=parse(h.availabilityConfig),p=parse(a.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,a.readerPin,h.observerPin,u.custodianPin,q.archivistPin,c.recoveryPin];
 const key=createPublicKey(c.recoveryPem);
 if(![...pins,c.encryptionCommitment].every(hex)||new Set([...pins,c.encryptionCommitment]).size!==19||key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==c.recoveryPin)throw Error('RECOVERY_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-ENCRYPTED-ARCHIVE-IDENTITY-V38',hash(c.archiveConfig),...pins,c.encryptionCommitment]));
 return {c,key,identity,genesis:hash(JSON.stringify(['PALACO-CITADEL-ENCRYPTED-ARCHIVE-GENESIS-V38',identity]))};
}
function masterKey(ctx,keyHex){
 if(!hex(keyHex))throw Error('KEY_FORMAT');
 const k=Buffer.from(keyHex,'hex');
 if(!timingSafeEqual(Buffer.from(ctx.c.encryptionCommitment,'hex'),Buffer.from(hash(Buffer.concat([Buffer.from('PALACO-CITADEL-ARCHIVE-KEY-V38:'),k])),'hex'))){k.fill(0);throw Error('KEY_COMMITMENT');}
 return k;
}
function floor(revision,head,floorRevision,floorHead){
 if(!Number.isSafeInteger(revision)||revision<1||revision>100||!Number.isSafeInteger(floorRevision)||floorRevision<0||floorRevision>=revision||![head,floorHead].every(hex))throw Error('FLOOR_CONTEXT');
}
function aad(ctx,e){return Buffer.from(JSON.stringify(['PALACO-CITADEL-ARCHIVE-AEAD-V38',ctx.identity,e.revision,e.head,e.floorRevision,e.floorHead,e.salt,e.nonce]));}
function decode64(s,max){if(typeof s!=='string'||s.length>Math.ceil(max*4/3)||!/^[A-Za-z0-9_-]+$/.test(s))throw Error('ENCODING');const b=Buffer.from(s,'base64url');if(b.length>max||b.toString('base64url')!==s)throw Error('ENCODING');return b;}
function envelope(ctx,text){
 const e=parse(text,MAX_ENVELOPE);
 if(!e||Object.keys(e).sort().join(',')!=='ciphertext,floorHead,floorRevision,head,identity,nonce,revision,salt,schema,tag'||e.schema!=='palaco-citadel-encrypted-archive-v38'||e.identity!==ctx.identity||!hex(e.salt)||typeof e.nonce!=='string'||!/^[a-f0-9]{24}$/.test(e.nonce)||typeof e.tag!=='string'||!/^[a-f0-9]{32}$/.test(e.tag))throw Error('ENVELOPE_CONTEXT');
 floor(e.revision,e.head,e.floorRevision,e.floorHead);
 return e;
}
function derived(ctx,k,e){return Buffer.from(hkdfSync('sha256',k,Buffer.from(e.salt,'hex'),Buffer.from('PALACO-CITADEL-ARCHIVE-AES256-GCM-V38:'+ctx.identity),32));}
function recover(ctx,text,keyHex){
 const e=envelope(ctx,text),k=masterKey(ctx,keyHex);let dk,plain,chunk,tail;
 try{
 dk=derived(ctx,k,e);
 const d=createDecipheriv('aes-256-gcm',dk,Buffer.from(e.nonce,'hex'));d.setAAD(aad(ctx,e));d.setAuthTag(Buffer.from(e.tag,'hex'));
 chunk=d.update(decode64(e.ciphertext,MAX_ARCHIVE+4100));tail=d.final();plain=Buffer.concat([chunk,tail]);
 if(plain.length<5)throw Error('PLAINTEXT');
 const n=plain.readUInt32BE(0);if(n<1||n>4096||plain.length<=4+n||plain.length-4-n>MAX_ARCHIVE)throw Error('PLAINTEXT');
 const receipt=utf8(plain.subarray(4,4+n)),archive=utf8(plain.subarray(4+n));
 const proof=verifyHistoricalArchive(archive,receipt,ctx.c.archiveConfig,e.revision,e.head,e.floorRevision,e.floorHead);
 if(proof.state!=='VERIFIED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY')throw Error('ARCHIVE_UNVERIFIED');
 return {revision:e.revision,head:e.head,floorRevision:e.floorRevision,floorHead:e.floorHead,archiveDigest:proof.archiveDigest,manifestDigest:proof.manifestDigest,envelopeDigest:hash(text),identity:ctx.identity,authorization:'DENY'};
 }finally{k.fill(0);dk?.fill(0);plain?.fill(0);chunk?.fill(0);tail?.fill(0);}
}
export function encryptHistoricalArchive(archiveText,receiptText,configText,keyHex,revision,head,floorRevision,floorHead){
 let k,dk,plain,ar,rr;
 try{
 gate();floor(revision,head,floorRevision,floorHead);const ctx=context(configText);
 const proof=verifyHistoricalArchive(archiveText,receiptText,ctx.c.archiveConfig,revision,head,floorRevision,floorHead);
 if(proof.state!=='VERIFIED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY')throw Error('ARCHIVE_UNVERIFIED');
 k=masterKey(ctx,keyHex);ar=Buffer.from(archiveText,'utf8');rr=Buffer.from(receiptText,'utf8');
 if(ar.length>MAX_ARCHIVE||rr.length>4096)throw Error('PLAINTEXT_LIMIT');
 const size=Buffer.alloc(4);size.writeUInt32BE(rr.length);plain=Buffer.concat([size,rr,ar]);
 const e={schema:'palaco-citadel-encrypted-archive-v38',identity:ctx.identity,revision,head,floorRevision,floorHead,salt:randomBytes(32).toString('hex'),nonce:randomBytes(12).toString('hex')};
 dk=derived(ctx,k,e);const cipher=createCipheriv('aes-256-gcm',dk,Buffer.from(e.nonce,'hex'));cipher.setAAD(aad(ctx,e));
 e.ciphertext=Buffer.concat([cipher.update(plain),cipher.final()]).toString('base64url');e.tag=cipher.getAuthTag().toString('hex');
 const envelopeText=JSON.stringify(e);if(Buffer.byteLength(envelopeText)>MAX_ENVELOPE)throw Error('ENVELOPE_LIMIT');
 return {state:'ENCRYPTED_ARCHIVE_EVIDENCE_ONLY',envelopeText,envelopeDigest:hash(envelopeText),identity:ctx.identity,authorization:'DENY'};
 }catch{return deny('ENCRYPTION_FAILURE');}finally{k?.fill(0);dk?.fill(0);plain?.fill(0);ar?.fill(0);rr?.fill(0);}
}
export function verifyEncryptedArchive(envelopeText,configText,keyHex,revision,head,floorRevision,floorHead){
 try{gate();const ctx=context(configText),r=recover(ctx,envelopeText,keyHex);
 if(r.revision!==revision||r.head!==head||r.floorRevision!==floorRevision||r.floorHead!==floorHead)throw Error('EXTERNAL_FLOOR');
 return {state:'VERIFIED_ENCRYPTED_ARCHIVE_EVIDENCE_ONLY',...r};
 }catch{return deny('RECOVERY_FAILURE');}
}
export function openEncryptedArchiveJournal(path,configText,initialize=false){
 gate();const ctx=context(configText);
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE encrypted_v38_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE encrypted_v38_records(sequence INTEGER PRIMARY KEY, envelope TEXT NOT NULL, receipt TEXT NOT NULL, head TEXT NOT NULL);');db.prepare('INSERT INTO encrypted_v38_identity VALUES(1,?)').run(ctx.identity);},true);
 if(db.prepare('SELECT identity FROM encrypted_v38_identity WHERE singleton=1').get()?.identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function describe(prior,e,text){
 if(prior.sequence>=32||(prior.sequence===0?e.floorRevision!==0:e.floorRevision!==prior.revision||e.floorHead!==prior.custodyHead))throw Error('ARCHIVE_SUCCESSION');
 const sequence=prior.sequence+1,envelopeDigest=hash(text),previous=prior.head;
 const receiptPayload=JSON.stringify(['PALACO-CITADEL-ENCRYPTED-RECOVERY-RECEIPT-V38',ctx.identity,ctx.c.recoveryPin,sequence,previous,e.revision,e.head,e.floorRevision,e.floorHead,envelopeDigest]);
 return {sequence,previous,revision:e.revision,custodyHead:e.head,envelopeDigest,receiptPayload};
 }
 function verifyReceipt(i,text){
 const r=parse(text,4096);if(!r||Object.keys(r).sort().join(',')!=='envelopeDigest,signature'||r.envelopeDigest!==i.envelopeDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RECEIPT_CONTEXT');
 const s=Buffer.from(r.signature,'base64url');if(s.length!==64||s.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(i.receiptPayload),{key:ctx.key,dsaEncoding:'ieee-p1363'},s))throw Error('RECEIPT_SIGNATURE');
 return hash(JSON.stringify([i.receiptPayload,r.signature]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM encrypted_v38_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:ctx.genesis,revision:0,custodyHead:null},bytes=0;const members=new Map();
 for(const r of db.prepare('SELECT * FROM encrypted_v38_records ORDER BY sequence').iterate()){
 if((bytes+=Buffer.byteLength(r.envelope)+Buffer.byteLength(r.receipt))>MAX_TOTAL)throw Error('LEDGER_LIMIT');
 const i=describe(prior,envelope(ctx,r.envelope),r.envelope),head=verifyReceipt(i,r.receipt);
 if(r.sequence!==i.sequence||r.head!==head)throw Error('LEDGER_CONFLICT');
 prior={...i,head};members.set(i.sequence,{...prior,envelopeText:r.envelope,receiptText:r.receipt});
 }return {prior,bytes,members};
 }
 function current(sequence,head){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function live(s,text,keyHex){
 const e=envelope(ctx,text),i=describe(s.prior,e,text),r=recover(ctx,text,keyHex);
 if(s.bytes+Buffer.byteLength(text)+4096>MAX_TOTAL)throw Error('LEDGER_LIMIT');return {...i,archiveDigest:r.archiveDigest,manifestDigest:r.manifestDigest};
 }
 function prepare(sequence,head,text,keyHex){try{gate();return tx(()=>({state:'PREPARED_ENCRYPTED_RECOVERY_EVIDENCE_ONLY',...live(current(sequence,head),text,keyHex),identity:ctx.identity,authorization:'DENY'}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(sequence,head,text,keyHex,receiptText){try{gate();return tx(()=>{
 const i=live(current(sequence,head),text,keyHex),next=verifyReceipt(i,receiptText);
 db.prepare('INSERT INTO encrypted_v38_records VALUES(?,?,?,?)').run(i.sequence,text,receiptText,next);
 return {state:'COMMITTED_ENCRYPTED_RECOVERY_EVIDENCE_ONLY',...i,head:next,identity:ctx.identity,authorization:'DENY'};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(sequence,head){try{gate();return tx(()=>({state:'VERIFIED_ENCRYPTED_JOURNAL_SIGNATURES_ONLY',...current(sequence,head).prior,identity:ctx.identity,authorization:'DENY'}));}catch{return deny('INSPECT_FAILURE');}}
 function recoverStored(sequence,head,selected,keyHex){try{gate();return tx(()=>{
 const r=current(sequence,head).members.get(selected);if(!r)throw Error('RECORD_MISSING');
 return {state:'RECOVERED_ENCRYPTED_ARCHIVE_EVIDENCE_ONLY',...recover(ctx,r.envelopeText,keyHex),journalSequence:r.sequence,journalHead:r.head,envelopeText:r.envelopeText,receiptText:r.receiptText};
 });}catch{return deny('RECOVERY_FAILURE');}}
 return Object.freeze({identity:ctx.identity,genesis:ctx.genesis,prepare,commit,inspect,recoverStored,close:()=>db.close()});
}
