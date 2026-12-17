// v37 bounded portable logical evidence archive. CI only; never authorizes execution.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {statSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openHistoricalCustodyJournal} from './registry-pin-historical-transport-custody-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_ARCHIVE=64*1024*1024,MAX_ROWS=13000;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(x,max=262144){if(typeof x!=='string'||Buffer.byteLength(x)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(x);}
function fileId(path){if(typeof path!=='string'||!path||path===':memory:')throw Error('SOURCE_PATH');const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
function context(configText){
 const c=parse(configText),u=parse(c.custodyConfig),h=parse(u.handoffConfig),a=parse(h.availabilityConfig),p=parse(a.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,a.readerPin,h.observerPin,u.custodianPin,c.archivistPin],key=createPublicKey(c.archivistPem);
 if(!pins.every(hex)||new Set(pins).size!==17||key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==c.archivistPin)throw Error('ARCHIVIST_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-PORTABLE-HISTORICAL-ARCHIVE-IDENTITY-V37',hash(c.custodyConfig),...pins]));
 return {c,key,identity};
}
// Fixed logical tables only; no archived SQL, file paths, executable code or SQLite images.
const schema={
 publication:[
 ['publication_v31_identity','singleton:i,identity:h',1],
 ['publication_v31_records','sequence:i,request_id:h,bundle:t,checkpoint:t,receipt:t,head:h',100],
 ['publication_v31_pending','singleton:i,request_id:h,bundle:t,checkpoint:t,sequence:i,previous:h,digest:h',0]],
 handoff:[
 ['handoff_v35_identity','singleton:i,identity:h,genesis:h',1],
 ['handoff_v35_records','sequence:i,challenge:h,response:t,link:t,head:h',1000],
 ['handoff_v35_pending','singleton:i,sequence:i,previous:h,challenge:h,digest:h',0]],
 custody:[
 ['custody_v36_identity','singleton:i,identity:h',1],
 ['custody_v36_checkpoints','revision:i,manifest:t,receipt:t,head:h',100]],
 transport:[
 ['transport_v34_identity','singleton:i,identity:h',1],
 ['transport_v34_records','sequence:i,nonce:h,result:t,receipt:t,head:h',100],
 ['transport_v34_pending','singleton:i,sequence:i,previous:h,nonce:h,phase:t,result:t,token:h',0]]
};
function columns(spec){return spec.split(',').map(x=>x.split(':'));}
function checkRow(row,cols,budget){
 if(!Array.isArray(row)||row.length!==cols.length||++budget.rows>MAX_ROWS)throw Error('ROW_LIMIT');
 for(let n=0;n<cols.length;n++){
 const type=cols[n][1],x=row[n];
 if(type==='i'?!Number.isSafeInteger(x)||x<1||x>1000:type==='h'?!hex(x):typeof x!=='string'||Buffer.byteLength(x)>32*1024*1024)throw Error('ROW_VALUE');
 }
 budget.bytes+=Buffer.byteLength(JSON.stringify(row))+1;if(budget.bytes>MAX_ARCHIVE)throw Error('ARCHIVE_LIMIT');
}
function readDataset(path,kind,budget){
 const db=new DatabaseSync(path,{readOnly:true});
 try{
 db.exec('BEGIN');const data=[];
 for(const [table,spec,max] of schema[kind]){
 const cols=columns(spec),names=cols.map(x=>x[0]),sum=names.map(n=>'coalesce(length(CAST('+n+' AS BLOB)),0)').join('+');
 const size=db.prepare('SELECT count(*) AS n,coalesce(sum('+sum+'),0) AS bytes FROM '+table).get();
 if(size.n>max||size.bytes>MAX_ARCHIVE-budget.bytes)throw Error('TABLE_LIMIT');
 const rows=[];
 for(const r of db.prepare('SELECT '+names.join(',')+' FROM '+table+' ORDER BY '+names[0]+' LIMIT '+(max+1)).iterate()){
 const row=names.map(n=>r[n]);checkRow(row,cols,budget);if(row[0]!==rows.length+1)throw Error('ROW_ORDER');rows.push(row);
 }
 if(rows.length!==size.n||(table.endsWith('_identity')&&rows.length!==1))throw Error('TABLE_CONTEXT');
 data.push(rows);
 }return data;
 }finally{db.close();}
}
function restoreDataset(path,kind,data,budget){
 if(!Array.isArray(data)||data.length!==schema[kind].length)throw Error('DATASET_CONTEXT');
 const db=new DatabaseSync(path);
 try{
 db.exec('BEGIN');
 for(const [n,[table,spec,max]] of schema[kind].entries()){
 const cols=columns(spec),rows=data[n];
 if(!Array.isArray(rows)||rows.length>max||(table.endsWith('_identity')&&rows.length!==1))throw Error('TABLE_CONTEXT');
 db.exec('CREATE TABLE '+table+'('+cols.map(([name,type],i)=>name+' '+(type==='i'?'INTEGER':'TEXT')+(i===0?' PRIMARY KEY':' NOT NULL')).join(',')+')');
 const insert=db.prepare('INSERT INTO '+table+' VALUES('+cols.map(()=>'?').join(',')+')');
 for(const [index,row] of rows.entries()){checkRow(row,cols,budget);if(row[0]!==index+1)throw Error('ROW_ORDER');insert.run(...row);}
 }
 db.exec('COMMIT');
 }finally{db.close();}
}
function expectation(revision,head,floorRevision,floorHead){
 if(!Number.isSafeInteger(revision)||revision<1||revision>100||!Number.isSafeInteger(floorRevision)||floorRevision<0||floorRevision>revision||![head,floorHead].every(hex))throw Error('EXTERNAL_FLOOR');
}
function receiptPayload(ctx,digest,revision,head,floorRevision,floorHead){
 return JSON.stringify(['PALACO-CITADEL-PORTABLE-HISTORICAL-ARCHIVE-V37',ctx.identity,ctx.c.archivistPin,revision,head,floorRevision,floorHead,digest]);
}
function replay(ctx,archiveText,revision,head,floorRevision,floorHead){
 expectation(revision,head,floorRevision,floorHead);
 const a=parse(archiveText,MAX_ARCHIVE);
 if(!a||Object.keys(a).sort().join(',')!=='custody,handoff,identity,publication,schema,transports'||a.schema!=='palaco-citadel-historical-archive-v37'||a.identity!==ctx.identity||!Array.isArray(a.transports)||a.transports.length<1||a.transports.length>1000)throw Error('ARCHIVE_CONTEXT');
 const d=mkdtempSync(join(tmpdir(),'citadel-v37-'));const budget={rows:0,bytes:0};
 try{
 const pp=join(d,'publication.db'),hp=join(d,'handoff.db'),cp=join(d,'custody.db');
 restoreDataset(pp,'publication',a.publication,budget);restoreDataset(hp,'handoff',a.handoff,budget);restoreDataset(cp,'custody',a.custody,budget);
 const paths=a.transports.map((data,n)=>{const p=join(d,'transport-'+n+'.db');restoreDataset(p,'transport',data,budget);return p;});
 const j=openHistoricalCustodyJournal(cp,ctx.c.custodyConfig,false,true);
 try{
 const observed=j.reconcile(revision,head,hp,pp,paths);
 if(observed.state!=='RECONCILED_HISTORICAL_CUSTODY_EVIDENCE_ONLY'||(floorRevision===0?j.genesis:a.custody[1][floorRevision-1]?.[3])!==floorHead)throw Error('ARCHIVE_CHAIN_CONFLICT');
 return {revision,head,floorRevision,floorHead,manifestDigest:observed.manifestDigest,totalTransportAttempts:observed.manifest.totalTransportAttempts,handoffSequence:observed.manifest.sequence,archiveDigest:hash(archiveText),identity:ctx.identity,authorization:'DENY'};
 }finally{j.close();}
 }finally{rmSync(d,{recursive:true,force:true});}
}
export function prepareHistoricalArchive(custodyPath,handoffPath,publicationPath,transportPaths,configText,revision,head,floorRevision,floorHead){
 try{
 gate();expectation(revision,head,floorRevision,floorHead);const ctx=context(configText);
 if(!Array.isArray(transportPaths)||transportPaths.length<1||transportPaths.length>1000)throw Error('SOURCE_COUNT');
 const paths=[custodyPath,handoffPath,publicationPath,...transportPaths];if(new Set(paths.map(fileId)).size!==paths.length)throw Error('SOURCE_ALIAS');
 const budget={rows:0,bytes:0};
 const archiveText=JSON.stringify({schema:'palaco-citadel-historical-archive-v37',identity:ctx.identity,publication:readDataset(publicationPath,'publication',budget),handoff:readDataset(handoffPath,'handoff',budget),custody:readDataset(custodyPath,'custody',budget),transports:transportPaths.map(p=>readDataset(p,'transport',budget))});
 const r=replay(ctx,archiveText,revision,head,floorRevision,floorHead);
 return {state:'PREPARED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY',...r,archiveText,receiptPayload:receiptPayload(ctx,r.archiveDigest,revision,head,floorRevision,floorHead)};
 }catch{return deny('ARCHIVE_PREPARE_FAILURE');}
}
export function verifyHistoricalArchive(archiveText,receiptText,configText,revision,head,floorRevision,floorHead){
 try{
 gate();expectation(revision,head,floorRevision,floorHead);const ctx=context(configText);
 if(typeof archiveText!=='string'||Buffer.byteLength(archiveText)>MAX_ARCHIVE)throw Error('ARCHIVE_LIMIT');
 const r=parse(receiptText,4096),digest=hash(archiveText),payload=receiptPayload(ctx,digest,revision,head,floorRevision,floorHead);
 if(!r||Object.keys(r).sort().join(',')!=='archiveDigest,signature'||r.archiveDigest!==digest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('ARCHIVE_RECEIPT');
 const sig=Buffer.from(r.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(payload),{key:ctx.key,dsaEncoding:'ieee-p1363'},sig))throw Error('ARCHIVE_SIGNATURE');
 return {state:'VERIFIED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY',...replay(ctx,archiveText,revision,head,floorRevision,floorHead)};
 }catch{return deny('ARCHIVE_VERIFICATION_FAILURE');}
}
