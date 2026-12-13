// v55 CI-only recovery custody ledger. All outcomes evidence only.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
import {prepareAbandonmentCustody} from './registry-pin-independent-abandonment-custody-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const bounded=n=>Number.isSafeInteger(n)&&n>=0&&n<=100;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function fileId(path){const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
function context(configText){
 const c=parse(configText,262144),p=c.writerPolicy;
 if(!p||p.abandonmentFence!==true||!hex(p.attestorPin))throw Error('POLICY');
 const key=createPublicKey(p.attestorPem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==p.attestorPin)throw Error('ATTESTOR_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-CUSTODY-IDENTITY-V55',hash(configText),p.attestorPin]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-CUSTODY-GENESIS-V55',identity]));
 return {key,pin:p.attestorPin,identity,genesis};
}
function describe(ctx,prior,m){
 if(prior.revision>=100||!m||Object.keys(m).sort().join(',')!=='entries,epoch,fenceDigest,genesis,governanceHead,governanceIdentity,history'||![m.fenceDigest,m.genesis,m.governanceHead,m.governanceIdentity].every(hex)||!bounded(m.epoch)||!Array.isArray(m.history)||m.history.length!==m.epoch||!Array.isArray(m.entries)||m.entries.length>100)throw Error('MANIFEST_CONTEXT');
 let last=m.genesis;
 for(const [n,e] of m.history.entries()){
 if(!e||Object.keys(e).sort().join(',')!=='epoch,head,permitDigest,previous'||e.epoch!==n+1||e.previous!==last||![e.head,e.permitDigest].every(hex))throw Error('HISTORY_CONTEXT');
 last=e.head;
 }
 if(last!==m.governanceHead)throw Error('HISTORY_HEAD');
 let nonce='';
 for(const e of m.entries){
 if(!e||Object.keys(e).sort().join(',')!=='certificateDigest,epoch,nonce,proofDigest,reason,scope'||![e.certificateDigest,e.nonce,e.proofDigest,e.scope].every(hex)||e.nonce<=nonce||!bounded(e.epoch)||e.epoch>m.epoch||!['SUPERSEDED','INTENT_CANCELLED','OPERATOR_ABORT'].includes(e.reason))throw Error('ENTRY_CONTEXT');
 nonce=e.nonce;
 }
 if(hash(JSON.stringify(['PALACO-CITADEL-SOURCE-ABANDONMENTS-V54',m.governanceIdentity,m.entries]))!==m.fenceDigest)throw Error('FENCE_DIGEST');
 if(prior.manifest){
 const a=prior.manifest;
 if(m.governanceIdentity!==a.governanceIdentity||m.genesis!==a.genesis||m.epoch<a.epoch||!exact(m.history.slice(0,a.epoch),a.history)||!a.entries.every(e=>m.entries.some(x=>exact(e,x)))||exact(a,m))throw Error('HISTORICAL_PREFIX');
 }
 const revision=prior.revision+1,manifestText=JSON.stringify(m),manifestDigest=hash(manifestText);
 const payload=JSON.stringify(['PALACO-CITADEL-RECOVERY-CUSTODY-CHECKPOINT-V55',ctx.identity,ctx.pin,revision,prior.head,manifestDigest,m.governanceIdentity,m.epoch,m.governanceHead,m.fenceDigest]);
 return {revision,previous:prior.head,manifestText,manifestDigest,payload,identity:ctx.identity,authorization:'DENY'};
}
function authenticate(ctx,i,receiptText){
 const r=parse(receiptText,4096);
 if(!r||Object.keys(r).sort().join(',')!=='manifestDigest,signature'||r.manifestDigest!==i.manifestDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RECEIPT');
 const b=Buffer.from(r.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(i.payload),{key:ctx.key,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');
 return hash(JSON.stringify([i.payload,r.signature]));
}
const root=ctx=>({revision:0,head:ctx.genesis,manifest:null});
function replay(ctx,rows){
 let prior=root(ctx),bytes=0;
 for(const r of rows){
 if((bytes+=Buffer.byteLength(r.manifest)+Buffer.byteLength(r.receipt))>32*1024*1024)throw Error('LEDGER_LIMIT');
 const m=parse(r.manifest,262144),i=describe(ctx,prior,m),head=authenticate(ctx,i,r.receipt);
 if(r.revision!==i.revision||r.head!==head||i.manifestText!==r.manifest)throw Error('CHECKPOINT_CONFLICT');
 prior={revision:i.revision,head,manifest:m};
 }
 return {prior,bytes};
}
export function verifyPortableRecoveryCustody(configText,bundleText,revision,head){
 try{gate();const ctx=context(configText),bundle=parse(bundleText,32*1024*1024);
 if(!bundle||Object.keys(bundle).sort().join(',')!=='identity,records,schema'||bundle.schema!=='palaco-recovery-custody-v55'||bundle.identity!==ctx.identity||!Array.isArray(bundle.records)||!bundle.records.length||bundle.records.length>100||bundle.records.some(r=>!r||Object.keys(r).sort().join(',')!=='head,manifest,receipt,revision'))throw Error('BUNDLE_CONTEXT');
 const {prior}=replay(ctx,bundle.records);
 if(prior.revision!==revision||prior.head!==head)throw Error('EXTERNAL_FLOOR');
 return {state:'VERIFIED_PORTABLE_RECOVERY_CUSTODY_EVIDENCE_ONLY',...prior,identity:ctx.identity,bundleDigest:hash(bundleText),authorization:'DENY'};
 }catch{return deny('PORTABLE_VERIFICATION_FAILURE');}
}
export function openRecoveryCustodyJournal(path,leftPath,rightPath,configText,initialize=false,readOnly=false){
 gate();const ctx=context(configText),{identity,genesis}=ctx;
 if(typeof path!=='string'||!path||path===':memory:'||typeof initialize!=='boolean'||typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('JOURNAL_CONTEXT');
 const ids=[fileId(leftPath),fileId(rightPath)];if(ids[0]===ids[1]||existsSync(path)&&ids.includes(fileId(path)))throw Error('SOURCE_ALIAS');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE recovery_v55_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE recovery_v55_records(revision INTEGER PRIMARY KEY,manifest TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO recovery_v55_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM recovery_v55_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function scan(){
 if(fileId(path)!==journalId)throw Error('JOURNAL_REPLACED');
 const rows=db.prepare('SELECT * FROM recovery_v55_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 return replay(ctx,db.prepare('SELECT * FROM recovery_v55_records ORDER BY revision').iterate());
 }
 function current(revision,head){const s=scan();if(s.prior.revision!==revision||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function observe(epoch,head){
 if(fileId(leftPath)!==ids[0]||fileId(rightPath)!==ids[1])throw Error('SOURCE_REPLACED');
 function source(path){
 const j=openThresholdRecoveryGovernance(path,configText,false,true);
 try{
 const h=j.exportRevocationHistory(epoch,head),f=j.exportAbandonmentFence(epoch,head);
 if(h.state!=='VERIFIED_REVOCATION_HISTORY_EVIDENCE_ONLY'||f.state!=='VERIFIED_SOURCE_ABANDONMENT_FENCE_EVIDENCE_ONLY'||h.identity!==f.identity)throw Error('SOURCE_UNVERIFIED');
 return {entries:f.entries,epoch,fenceDigest:f.digest,genesis:h.genesis,governanceHead:head,governanceIdentity:f.identity,history:h.entries.map(e=>({epoch:e.epoch,head:e.head,permitDigest:e.permitDigest,previous:e.previous}))};
 }finally{j.close();}
 }
 const l=source(leftPath),r=source(rightPath),c=prepareAbandonmentCustody(configText,leftPath,rightPath,epoch,head);
 if(!exact(l,r)||c.state!=='PREPARED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY'||c.digest!==l.fenceDigest||c.identity!==l.governanceIdentity||fileId(leftPath)!==ids[0]||fileId(rightPath)!==ids[1])throw Error('SOURCE_DIVERGENCE');
 return l;
 }
 function prepare(revision,head,epoch,governanceHead){try{gate();return tx(()=>({state:'PREPARED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY',...describe(ctx,current(revision,head).prior,observe(epoch,governanceHead))}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(revision,head,epoch,governanceHead,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(revision,head),i=describe(ctx,s.prior,observe(epoch,governanceHead)),next=authenticate(ctx,i,receiptText);
 if(Buffer.byteLength(i.manifestText)>262144||s.bytes+Buffer.byteLength(i.manifestText)+Buffer.byteLength(receiptText)>32*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO recovery_v55_records VALUES(?,?,?,?)').run(i.revision,i.manifestText,receiptText,next);
 return {state:'COMMITTED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY',...i,head:next};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(revision,head){try{gate();return tx(()=>({state:'VERIFIED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY',...current(revision,head).prior,identity,authorization:'DENY'}));}catch{return deny('INSPECT_FAILURE');}}
 function verifyForWrite(revision,head,epoch,governanceHead){try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(!prior.manifest||!exact(prior.manifest,observe(epoch,governanceHead)))throw Error('RECOVERY_CUSTODY_CONFLICT');
 return {state:'VERIFIED_RECOVERY_CUSTODY_PREFLIGHT_EVIDENCE_ONLY',revision,head,identity,fenceDigest:prior.manifest.fenceDigest,governanceHead,epoch,authorization:'DENY'};
 });}catch{return deny('PREFLIGHT_FAILURE');}}
 function exportHistory(revision,head){try{gate();return tx(()=>{
 current(revision,head);if(revision<1)throw Error('CHECKPOINT_REQUIRED');
 const bundleText=JSON.stringify({identity,records:db.prepare('SELECT * FROM recovery_v55_records ORDER BY revision').all(),schema:'palaco-recovery-custody-v55'});
 if(Buffer.byteLength(bundleText)>32*1024*1024)throw Error('BUNDLE_LIMIT');
 return {state:'EXPORTED_RECOVERY_CUSTODY_HISTORY_EVIDENCE_ONLY',revision,head,identity,bundleText,bundleDigest:hash(bundleText),authorization:'DENY'};
 });}catch{return deny('EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,prepare,commit,inspect,verifyForWrite,exportHistory,close:()=>db.close()});
}
