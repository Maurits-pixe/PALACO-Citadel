// v36 CI-only cross-journal history checkpoint. All results deny authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {statSync,existsSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {openReadbackHandoffJournal} from './registry-pin-sealed-readback-handoff-ci.mjs';
import {openTransportIncidentJournal} from './registry-pin-transport-incident-journal-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(s);}
function fileId(path){if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
function context(configText){
 const c=parse(configText),h=parse(c.handoffConfig),a=parse(h.availabilityConfig),p=parse(a.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,a.readerPin,h.observerPin,c.custodianPin];
 const key=createPublicKey(c.custodianPem);
 if(!pins.every(hex)||new Set(pins).size!==16||key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==c.custodianPin)throw Error('CUSTODIAN_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-HISTORICAL-CUSTODY-IDENTITY-V36',hash(c.handoffConfig),...pins]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-HISTORICAL-CUSTODY-GENESIS-V36',identity]));
 return {c,h,key,identity,genesis};
}
function observe(ctx,handoffPath,publicationPath,paths,sequence,head,floorSequence,floorHead){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>1000||!Number.isSafeInteger(floorSequence)||floorSequence<0||floorSequence>sequence||![head,floorHead].every(hex)||!Array.isArray(paths)||paths.length!==sequence)throw Error('FLOOR_CONTEXT');
 const seen=new Set([fileId(handoffPath),fileId(publicationPath)]);if(seen.size!==2)throw Error('SOURCE_ALIAS');
 const j=openReadbackHandoffJournal(handoffPath,publicationPath,ctx.c.handoffConfig,false,true);
 let h;try{h=j.exportVerifiedHandoffs(sequence,head);}finally{j.close();}
 if(h.state!=='VERIFIED_HANDOFF_HISTORY_EVIDENCE_ONLY'||h.entries.length!==sequence||(floorSequence===0?h.genesis:h.entries[floorSequence-1].head)!==floorHead)throw Error('HANDOFF_FLOOR_CONFLICT');
 const entries=[];let total=0;
 for(let n=0;n<h.entries.length;n++){
 const e=h.entries[n],link=parse(e.linkText,32*1024*1024),id=fileId(paths[n]);
 if(seen.has(id))throw Error('SOURCE_ALIAS');seen.add(id);
 const config=JSON.stringify({availabilityConfig:ctx.h.availabilityConfig,challengeText:e.challengeText,transportConfig:ctx.h.transportConfig,observerPem:ctx.h.observerPem,observerPin:ctx.h.observerPin});
 const tr=openTransportIncidentJournal(paths[n],config,false,true);
 let r;try{r=tr.exportVerifiedHistory(link.sequence,link.head);}finally{tr.close();}
 const z=r.terminal;
 if(r.state!=='VERIFIED_TRANSPORT_HISTORY_EVIDENCE_ONLY'||r.identity!==link.identity||!z||z.attemptId!==link.attemptId||z.previous!==link.previous||z.receiptText!==link.receiptText||z.resultText!==link.resultText||z.head!==link.head||r.entries.length!==link.sequence)throw Error('TRANSPORT_HISTORY_CONFLICT');
 total+=r.entries.length;if(total>10000)throw Error('HISTORY_LIMIT');
 entries.push({sequence:n+1,handoffHead:e.head,challengeDigest:parse(e.challengeText).pendingDigest,linkDigest:hash(e.linkText),transportIdentity:r.identity,transportSequence:r.sequence,transportHead:r.head,historyDigest:hash(JSON.stringify(r.entries))});
 }
 return {handoffIdentity:h.identity,handoffGenesis:h.genesis,sequence,head,floorSequence,floorHead,entries,totalTransportAttempts:total};
}
function checkpoint(ctx,prior,manifest){
 const text=JSON.stringify(manifest),digest=hash(text),revision=prior.revision+1;
 const payload=JSON.stringify(['PALACO-CITADEL-HISTORICAL-CUSTODY-CHECKPOINT-V36',ctx.identity,ctx.c.custodianPin,revision,prior.head,digest,manifest.sequence,manifest.head]);
 return {revision,previous:prior.head,manifestText:text,manifestDigest:digest,checkpointPayload:payload};
}
export function openHistoricalCustodyJournal(path,configText,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('READ_ONLY_MODE');
 gate();const ctx=context(configText);
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE custody_v36_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE custody_v36_checkpoints(revision INTEGER PRIMARY KEY,manifest TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO custody_v36_identity VALUES(1,?)').run(ctx.identity);},true);
 if(db.prepare('SELECT identity FROM custody_v36_identity WHERE singleton=1').get()?.identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function validateManifest(m,prior){
 if(!m||Object.keys(m).sort().join(',')!=='entries,floorHead,floorSequence,handoffGenesis,handoffIdentity,head,sequence,totalTransportAttempts'||![m.handoffGenesis,m.handoffIdentity,m.head,m.floorHead].every(hex)||!Number.isSafeInteger(m.sequence)||m.sequence<1||m.sequence>1000||!Array.isArray(m.entries)||m.entries.length!==m.sequence||!Number.isSafeInteger(m.floorSequence)||m.floorSequence<0||m.floorSequence>m.sequence||(m.floorSequence===0?m.handoffGenesis:m.entries[m.floorSequence-1]?.handoffHead)!==m.floorHead)throw Error('MANIFEST_CONTEXT');
 let total=0;const ids=new Set();
 for(const [n,e] of m.entries.entries()){
 if(!e||Object.keys(e).sort().join(',')!=='challengeDigest,handoffHead,historyDigest,linkDigest,sequence,transportHead,transportIdentity,transportSequence'||e.sequence!==n+1||![e.handoffHead,e.challengeDigest,e.linkDigest,e.transportIdentity,e.transportHead,e.historyDigest].every(hex)||!Number.isSafeInteger(e.transportSequence)||e.transportSequence<1||e.transportSequence>100||ids.has(e.transportIdentity))throw Error('MANIFEST_ENTRY');
 ids.add(e.transportIdentity);total+=e.transportSequence;
 }
 if(total!==m.totalTransportAttempts||total>10000||m.entries.at(-1).handoffHead!==m.head)throw Error('MANIFEST_TOTAL');
 if(prior.manifest){
 const p=prior.manifest;
 if(m.handoffIdentity!==p.handoffIdentity||m.handoffGenesis!==p.handoffGenesis||m.sequence<=p.sequence||m.floorSequence!==p.sequence||m.floorHead!==p.head||JSON.stringify(m.entries.slice(0,p.sequence))!==JSON.stringify(p.entries))throw Error('HISTORICAL_PREFIX_CONFLICT');
 }else if(m.floorSequence!==0)throw Error('INITIAL_FLOOR');
 }
 function verifyReceipt(cp,text){
 const r=parse(text,4096);
 if(!r||Object.keys(r).sort().join(',')!=='manifestDigest,signature'||r.manifestDigest!==cp.manifestDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('CHECKPOINT_CONTEXT');
 const s=Buffer.from(r.signature,'base64url');
 if(s.length!==64||s.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(cp.checkpointPayload),{key:ctx.key,dsaEncoding:'ieee-p1363'},s))throw Error('CHECKPOINT_SIGNATURE');
 return hash(JSON.stringify([cp.checkpointPayload,r.signature]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM custody_v36_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 let prior={revision:0,head:ctx.genesis,manifest:null},bytes=0;
 for(const r of db.prepare('SELECT * FROM custody_v36_checkpoints ORDER BY revision').iterate()){
 if(prior.revision>=100||(bytes+=Buffer.byteLength(r.manifest)+Buffer.byteLength(r.receipt))>64*1024*1024)throw Error('LEDGER_LIMIT');
 const m=parse(r.manifest,1024*1024);validateManifest(m,prior);const cp=checkpoint(ctx,prior,m),head=verifyReceipt(cp,r.receipt);
 if(r.revision!==cp.revision||r.manifest!==cp.manifestText||r.head!==head)throw Error('CHECKPOINT_CONFLICT');
 prior={revision:r.revision,head,manifest:m};
 }return {prior,bytes};
 }
 function current(revision,head){const s=scan();if(s.prior.revision!==revision||s.prior.head!==head)throw Error('EXTERNAL_FLOOR_CONFLICT');return s;}
 function live(prior,handoffPath,publicationPath,paths,sequence,head,floorSequence,floorHead){
 const id=fileId(path);if([handoffPath,publicationPath,...paths].some(p=>fileId(p)===id))throw Error('SOURCE_ALIAS');
 const m=observe(ctx,handoffPath,publicationPath,paths,sequence,head,floorSequence,floorHead);validateManifest(m,prior);return checkpoint(ctx,prior,m);
 }
 function prepare(revision,head,...sources){try{gate();return tx(()=>{const s=current(revision,head);if(revision>=100)throw Error('LEDGER_LIMIT');return {state:'PREPARED_HISTORICAL_CUSTODY_EVIDENCE_ONLY',...live(s.prior,...sources),identity:ctx.identity,authorization:'DENY'};});}catch{return deny('PREPARE_FAILURE');}}
 function commit(revision,head,receiptText,...sources){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(revision,head);if(revision>=100)throw Error('LEDGER_LIMIT');
 const cp=live(s.prior,...sources),next=verifyReceipt(cp,receiptText);
 if(s.bytes+Buffer.byteLength(cp.manifestText)+Buffer.byteLength(receiptText)>64*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO custody_v36_checkpoints VALUES(?,?,?,?)').run(cp.revision,cp.manifestText,receiptText,next);
 return {state:'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY',...cp,head:next,identity:ctx.identity,authorization:'DENY'};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(revision,head){try{gate();return tx(()=>{const {prior}=current(revision,head);return {state:'VERIFIED_HISTORICAL_CUSTODY_EVIDENCE_ONLY',...prior,identity:ctx.identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}}
 function reconcile(revision,head,handoffPath,publicationPath,paths){
 try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(!prior.manifest)throw Error('EMPTY_CHECKPOINT');
 const id=fileId(path);if([handoffPath,publicationPath,...paths].some(p=>fileId(p)===id))throw Error('SOURCE_ALIAS');
 const m=prior.manifest,observed=observe(ctx,handoffPath,publicationPath,paths,m.sequence,m.head,m.floorSequence,m.floorHead);
 if(JSON.stringify(observed)!==JSON.stringify(m))throw Error('MANIFEST_CONFLICT');
 return {state:'RECONCILED_HISTORICAL_CUSTODY_EVIDENCE_ONLY',revision,head,identity:ctx.identity,manifestDigest:hash(JSON.stringify(m)),manifest:m,authorization:'DENY'};
 });}catch{return deny('RECONCILIATION_FAILURE');}}
 return Object.freeze({identity:ctx.identity,genesis:ctx.genesis,prepare,commit,inspect,reconcile,close:()=>db.close()});
}
