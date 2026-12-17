// v41 CI-only independent witnessed governance fork custody. Never grants authority.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(x,max=262144){if(typeof x!=='string'||Buffer.byteLength(x)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(x);}
function fileId(path){const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
function signature(key,payload,s){
 if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))throw Error('SIGNATURE');
 const b=Buffer.from(s,'base64url');
 if(b.length!==64||b.toString('base64url')!==s||!verify('sha256',Buffer.from(payload),{key,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');
}
function context(text){
 const c=parse(text);parse(c.governanceConfig);
 if(!Array.isArray(c.witnesses)||c.witnesses.length!==2)throw Error('WITNESS_COUNT');
 let prev='';const witnesses=new Map();
 for(const w of c.witnesses){
 if(!w||Object.keys(w).sort().join(',')!=='pem,pin'||!hex(w.pin)||w.pin<=prev)throw Error('WITNESS_CONTEXT');
 const k=createPublicKey(w.pem);
 if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==w.pin)throw Error('WITNESS_PIN');
 witnesses.set(w.pin,k);prev=w.pin;
 }
 const identity=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-FORK-CUSTODY-IDENTITY-V41',hash(c.governanceConfig),...witnesses.keys()]));
 return {c,witnesses,identity,genesis:hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-FORK-CUSTODY-GENESIS-V41',identity]))};
}
function orderedPins(a,min,max){return Array.isArray(a)&&a.length>=min&&a.length<=max&&a.every((x,n)=>hex(x)&&(n===0||x>a[n-1]));}
function validateSide(s){
 if(!s||Object.keys(s).sort().join(',')!=='entries,epoch,head,usedPins'||!Number.isSafeInteger(s.epoch)||s.epoch<0||s.epoch>100||!hex(s.head)||!Array.isArray(s.entries)||s.entries.length!==s.epoch||!orderedPins(s.usedPins,31,3000))throw Error('SIDE_CONTEXT');
}
function validateEntries(side,genesis){
 let prior=genesis;
 for(const [n,e] of side.entries.entries()){
 if(!e||Object.keys(e).sort().join(',')!=='action,currentSigners,decisionDigest,epoch,head,previous,transitionDigest'||e.epoch!==n+1||e.previous!==prior||![e.head,e.decisionDigest,e.transitionDigest].every(hex)||!['ROTATE','REVOKE','ROSTER'].includes(e.action)||!orderedPins(e.currentSigners,9,12)||!e.currentSigners.every(p=>side.usedPins.includes(p)))throw Error('ENTRY_CONTEXT');
 prior=e.head;
 }
 if(prior!==side.head)throw Error('SIDE_HEAD');
}
function classify(left,right){
 const common=Math.min(left.epoch,right.epoch);
 for(let n=0;n<common;n++){
 const a=left.entries[n],b=right.entries[n];
 if(a.head!==b.head){
 if(a.previous!==b.previous)throw Error('FORK_PREDECESSOR');
 const shared=a.currentSigners.filter(p=>b.currentSigners.includes(p));
 if(shared.length<6)throw Error('QUORUM_INTERSECTION');
 return {kind:a.decisionDigest===b.decisionDigest?'REPRESENTATION_FORK':'CONFLICTING_DECISIONS',epoch:n+1,previous:a.previous,leftHead:a.head,rightHead:b.head,sharedSigners:shared};
 }
 if(JSON.stringify(a)!==JSON.stringify(b))throw Error('SHARED_HEAD_CONFLICT');
 }
 return {kind:left.epoch===right.epoch?'EQUAL':'PREFIX_COMPATIBLE',epoch:common,previous:null,leftHead:left.head,rightHead:right.head,sharedSigners:[]};
}
function isFork(r){return r.kind==='REPRESENTATION_FORK'||r.kind==='CONFLICTING_DECISIONS';}
function validateManifest(ctx,m,prior){
 if(!m||Object.keys(m).sort().join(',')!=='comparison,genesis,governanceIdentity,left,right'||![m.genesis,m.governanceIdentity].every(hex))throw Error('MANIFEST_CONTEXT');
 for(const s of [m.left,m.right]){validateSide(s);validateEntries(s,m.genesis);if([...ctx.witnesses.keys()].some(p=>s.usedPins.includes(p)))throw Error('WITNESS_ROLE_CONFLICT');}
 if(JSON.stringify(m.comparison)!==JSON.stringify(classify(m.left,m.right)))throw Error('COMPARISON_CONFLICT');
 if(prior.manifest){
 const p=prior.manifest;
 if(isFork(p.comparison)||p.governanceIdentity!==m.governanceIdentity||p.genesis!==m.genesis)throw Error('QUARANTINED_OR_IDENTITY');
 for(const side of ['left','right']){
 const old=p[side],next=m[side];
 if(next.epoch<old.epoch||JSON.stringify(next.entries.slice(0,old.epoch))!==JSON.stringify(old.entries)||!old.usedPins.every(pin=>next.usedPins.includes(pin)))throw Error('HISTORICAL_PREFIX');
 }
 if(p.left.epoch===m.left.epoch&&p.right.epoch===m.right.epoch)throw Error('NO_ADVANCEMENT');
 }
}
function observe(ctx,leftPath,leftEpoch,leftHead,rightPath,rightEpoch,rightHead){
 if(fileId(leftPath)===fileId(rightPath))throw Error('SOURCE_ALIAS');
 function read(path,epoch,head){
 const j=openThresholdRecoveryGovernance(path,ctx.c.governanceConfig,false,true);
 try{
 const r=j.exportVerifiedHistory(epoch,head);
 if(r.state!=='VERIFIED_GOVERNANCE_SIGNATURE_HISTORY_EVIDENCE_ONLY')throw Error('HISTORY_UNVERIFIED');
 return r;
 }finally{j.close();}
 }
 const a=read(leftPath,leftEpoch,leftHead),b=read(rightPath,rightEpoch,rightHead);
 if(a.identity!==b.identity||a.genesis!==b.genesis)throw Error('GOVERNANCE_IDENTITY');
 const side=r=>({epoch:r.epoch,head:r.head,entries:r.entries,usedPins:r.usedPins});
 const left=side(a),right=side(b);
 return {governanceIdentity:a.identity,genesis:a.genesis,left,right,comparison:classify(left,right)};
}
export function openGovernanceForkCustody(path,configText,initialize=false){
 gate();const ctx=context(configText);
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE fork_v41_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE fork_v41_records(revision INTEGER PRIMARY KEY,manifest TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO fork_v41_identity VALUES(1,?)').run(ctx.identity);},true);
 if(db.prepare('SELECT identity FROM fork_v41_identity WHERE singleton=1').get()?.identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function describe(prior,m){
 if(prior.revision>=100)throw Error('CHECKPOINT_LIMIT');
 validateManifest(ctx,m,prior);const manifestText=JSON.stringify(m),manifestDigest=hash(manifestText),revision=prior.revision+1;
 const receiptPayload=JSON.stringify(['PALACO-CITADEL-GOVERNANCE-FORK-CHECKPOINT-V41',ctx.identity,revision,prior.head,manifestDigest,m.comparison.kind]);
 return {revision,previous:prior.head,manifestText,manifestDigest,receiptPayload,comparison:m.comparison,authorization:'DENY'};
 }
 function authenticate(i,text){
 const r=parse(text,4096);
 if(!r||Object.keys(r).sort().join(',')!=='manifestDigest,witnesses'||r.manifestDigest!==i.manifestDigest||!Array.isArray(r.witnesses)||r.witnesses.length!==2)throw Error('RECEIPT_CONTEXT');
 const pins=[...ctx.witnesses.keys()];
 for(const [n,w] of r.witnesses.entries()){
 if(!w||Object.keys(w).sort().join(',')!=='pin,signature'||w.pin!==pins[n])throw Error('WITNESS_CONTEXT');
 signature(ctx.witnesses.get(w.pin),i.receiptPayload,w.signature);
 }
 return hash(JSON.stringify([i.receiptPayload,r.witnesses]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM fork_v41_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 let prior={revision:0,head:ctx.genesis,manifest:null},bytes=0;
 for(const r of db.prepare('SELECT * FROM fork_v41_records ORDER BY revision').iterate()){
 if((bytes+=Buffer.byteLength(r.manifest)+Buffer.byteLength(r.receipt))>64*1024*1024)throw Error('LEDGER_LIMIT');
 const m=parse(r.manifest,2*1024*1024),i=describe(prior,m),head=authenticate(i,r.receipt);
 if(r.revision!==i.revision||r.manifest!==i.manifestText||r.head!==head)throw Error('CHECKPOINT_CONFLICT');
 prior={revision:i.revision,head,manifest:m};
 }
 return {prior,bytes};
 }
 function current(revision,head){const s=scan();if(s.prior.revision!==revision||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function live(prior,sources){
 if(prior.manifest&&isFork(prior.manifest.comparison))throw Error('QUARANTINED');
 if([sources[0],sources[3]].some(p=>fileId(p)===fileId(path)))throw Error('SOURCE_ALIAS');
 return describe(prior,observe(ctx,...sources));
 }
 function prepare(revision,head,...sources){try{gate();return tx(()=>({state:'PREPARED_GOVERNANCE_FORK_EVIDENCE_ONLY',...live(current(revision,head).prior,sources),identity:ctx.identity}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(revision,head,receiptText,...sources){try{gate();return tx(()=>{
 const s=current(revision,head),i=live(s.prior,sources),next=authenticate(i,receiptText);
 if(Buffer.byteLength(i.manifestText)>2*1024*1024||s.bytes+Buffer.byteLength(i.manifestText)+Buffer.byteLength(receiptText)>64*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO fork_v41_records VALUES(?,?,?,?)').run(i.revision,i.manifestText,receiptText,next);
 return {state:isFork(i.comparison)?'QUARANTINED':'COMMITTED_GOVERNANCE_COMPARISON_EVIDENCE_ONLY',...i,head:next,identity:ctx.identity};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(revision,head){try{gate();return tx(()=>{
 const {prior}=current(revision,head),quarantined=prior.manifest!==null&&isFork(prior.manifest.comparison);
 return {state:quarantined?'QUARANTINED':'VERIFIED_GOVERNANCE_FORK_CUSTODY_EVIDENCE_ONLY',...prior,identity:ctx.identity,authorization:'DENY'};
 });}catch{return deny('INSPECT_FAILURE');}}
 return Object.freeze({identity:ctx.identity,genesis:ctx.genesis,prepare,commit,inspect,close:()=>db.close()});
}
