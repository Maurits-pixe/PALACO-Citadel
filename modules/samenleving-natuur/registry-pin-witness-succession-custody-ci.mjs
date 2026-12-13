// v42 CI-only witness succession and quarantine-gated governance route.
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
function roster(list){
 if(!Array.isArray(list)||list.length!==2)throw Error('WITNESS_COUNT');
 let prev='';const witnesses=new Map();
 for(const w of list){
 if(!w||Object.keys(w).sort().join(',')!=='pem,pin'||!hex(w.pin)||w.pin<=prev)throw Error('WITNESS_CONTEXT');
 const k=createPublicKey(w.pem);
 if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==w.pin)throw Error('WITNESS_PIN');
 witnesses.set(w.pin,k);prev=w.pin;
 }
 return witnesses;
}
function context(text){const c=parse(text);parse(c.governanceConfig);const witnesses=roster(c.witnesses);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-FORK-CUSTODY-IDENTITY-V42',hash(c.governanceConfig),...witnesses.keys()]));
 return {c,witnesses,identity,genesis:hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-FORK-CUSTODY-GENESIS-V42',identity]))};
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
function validateManifest(ctx,m,prior,allowEqual=false){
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
 if(!allowEqual&&p.left.epoch===m.left.epoch&&p.right.epoch===m.right.epoch)throw Error('NO_ADVANCEMENT');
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
export function openWitnessSuccessionCustody(path,configText,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('READ_ONLY_MODE');
 gate();const ctx=context(configText);
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE custody_v42_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE custody_v42_records(revision INTEGER PRIMARY KEY,record TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO custody_v42_identity VALUES(1,?)').run(ctx.identity);},true);
 if(db.prepare('SELECT identity FROM custody_v42_identity WHERE singleton=1').get()?.identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function describe(prior,record){
 if(prior.revision>=100||!record||Object.keys(record).sort().join(',')!=='kind,manifest,nextWitnesses'||!['COMPARE','SUCCESSION'].includes(record.kind))throw Error('RECORD_CONTEXT');
 const m=record.manifest,rotating=record.kind==='SUCCESSION';
 validateManifest({witnesses:prior.active},m,prior,rotating);
 // All historically used witness pins, not just the current set, are excluded from governance.
 if([m.left,m.right].some(s=>s.usedPins.some(p=>prior.used.has(p))))throw Error('HISTORICAL_WITNESS_ROLE_CONFLICT');
 let next=null;
 if(rotating){
 if(!prior.manifest||prior.manifest.comparison.kind!=='EQUAL'||JSON.stringify(m)!==JSON.stringify(prior.manifest))throw Error('SUCCESSION_REQUIRES_EQUAL_CHECKPOINT');
 next=roster(record.nextWitnesses);
 if(JSON.stringify([...next.keys()])===JSON.stringify([...prior.active.keys()]))throw Error('NO_WITNESS_CHANGE');
 for(const pin of next.keys())if((prior.used.has(pin)&&!prior.active.has(pin))||m.left.usedPins.includes(pin)||m.right.usedPins.includes(pin))throw Error('WITNESS_REUSE');
 }else if(record.nextWitnesses!==null)throw Error('UNEXPECTED_WITNESSES');
 const recordText=JSON.stringify(record),recordDigest=hash(recordText),revision=prior.revision+1;
 const payload=JSON.stringify(['PALACO-CITADEL-WITNESS-SUCCESSION-CHECKPOINT-V42',ctx.identity,revision,prior.head,record.kind,recordDigest,[...prior.active.keys()],next?[...next.keys()]:null]);
 return {revision,previous:prior.head,recordText,recordDigest,kind:record.kind,comparison:m.comparison,currentPayload:JSON.stringify(['PALACO-CITADEL-CURRENT-WITNESSES-V42',payload]),successorPayload:next?JSON.stringify(['PALACO-CITADEL-SUCCESSOR-WITNESSES-V42',payload]):null,payload,next,manifest:m,authorization:'DENY'};
 }
 function signatures(keys,payload,list){
 if(!Array.isArray(list)||list.length!==2)throw Error('SIGNATURE_COUNT');
 for(const [n,pin] of [...keys.keys()].entries()){
 const s=list[n];if(!s||Object.keys(s).sort().join(',')!=='pin,signature'||s.pin!==pin)throw Error('WITNESS_CONTEXT');
 signature(keys.get(pin),payload,s.signature);
 }
 }
 function authenticate(prior,i,text){
 const r=parse(text,8192);
 if(!r||Object.keys(r).sort().join(',')!=='current,recordDigest,successor'||r.recordDigest!==i.recordDigest)throw Error('RECEIPT_CONTEXT');
 signatures(prior.active,i.currentPayload,r.current);
 if(i.next)signatures(i.next,i.successorPayload,r.successor);else if(r.successor!==null)throw Error('UNEXPECTED_SIGNATURES');
 return hash(JSON.stringify([i.payload,r.current,r.successor]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM custody_v42_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==ctx.identity)throw Error('IDENTITY_CONFLICT');
 let prior={revision:0,head:ctx.genesis,manifest:null,active:ctx.witnesses,used:new Set(ctx.witnesses.keys())},bytes=0;
 for(const r of db.prepare('SELECT * FROM custody_v42_records ORDER BY revision').iterate()){
 if((bytes+=Buffer.byteLength(r.record)+Buffer.byteLength(r.receipt))>64*1024*1024)throw Error('LEDGER_LIMIT');
 const i=describe(prior,parse(r.record,2*1024*1024)),head=authenticate(prior,i,r.receipt);
 if(r.revision!==i.revision||r.record!==i.recordText||r.head!==head)throw Error('CHECKPOINT_CONFLICT');
 const active=i.next??prior.active,used=new Set([...prior.used,...active.keys()]);
 prior={revision:i.revision,head,manifest:i.manifest,active,used};
 }return {prior,bytes};
 }
 function current(revision,head){const s=scan();if(s.prior.revision!==revision||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function sourceManifest(sources){
 if([sources[0],sources[3]].some(p=>fileId(p)===fileId(path)))throw Error('SOURCE_ALIAS');
 return observe(ctx,...sources);
 }
 function live(prior,kind,nextWitnesses,sources){return describe(prior,{kind,manifest:sourceManifest(sources),nextWitnesses});}
 function view(i){const {next,manifest,payload,...r}=i;return {...r,identity:ctx.identity};}
 function prepare(revision,head,kind,nextWitnesses,...sources){try{gate();return tx(()=>({state:'PREPARED_WITNESS_CUSTODY_EVIDENCE_ONLY',...view(live(current(revision,head).prior,kind,nextWitnesses,sources))}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(revision,head,kind,nextWitnesses,receiptText,...sources){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(revision,head),i=live(s.prior,kind,nextWitnesses,sources),next=authenticate(s.prior,i,receiptText);
 if(Buffer.byteLength(i.recordText)>2*1024*1024||s.bytes+Buffer.byteLength(i.recordText)+Buffer.byteLength(receiptText)>64*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO custody_v42_records VALUES(?,?,?,?)').run(i.revision,i.recordText,receiptText,next);
 return {state:isFork(i.comparison)?'QUARANTINED':i.kind==='SUCCESSION'?'COMMITTED_WITNESS_SUCCESSION_EVIDENCE_ONLY':'COMMITTED_WITNESS_COMPARISON_EVIDENCE_ONLY',...view(i),head:next};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(revision,head){try{gate();return tx(()=>{
 const {prior}=current(revision,head),quarantined=prior.manifest!==null&&isFork(prior.manifest.comparison);
 return {state:quarantined?'QUARANTINED':'VERIFIED_WITNESS_CUSTODY_EVIDENCE_ONLY',revision,head,manifest:prior.manifest,activeWitnessPins:[...prior.active.keys()],retiredWitnessPins:[...prior.used].filter(p=>!prior.active.has(p)),identity:ctx.identity,authorization:'DENY'};
 });}catch{return deny('INSPECT_FAILURE');}}
 function guarded(prior,sources){
 if(!prior.manifest||prior.manifest.comparison.kind!=='EQUAL')throw Error('EQUAL_CHECKPOINT_REQUIRED');
 const m=sourceManifest(sources);if(JSON.stringify(m)!==JSON.stringify(prior.manifest))throw Error('LIVE_CHECKPOINT_CONFLICT');
 return m;
 }
 function permittedTransition(prior,text){
 const r=parse(text);
 if(r.action==='ROTATE'){
 const c=parse(r.nextConfig);if(prior.used.has(c.recoveryPin)||prior.used.has(c.encryptionCommitment))throw Error('WITNESS_ROLE_CONFLICT');
 }else if(r.action==='ROSTER'){
 if(!Array.isArray(r.nextRoster)||r.nextRoster.some(x=>prior.used.has(x?.pin)))throw Error('WITNESS_ROLE_CONFLICT');
 }
 }
 // This gate serializes its own callers. v40 source writes are separate transactions.
 // A successful left advance makes the old equal checkpoint unusable until reconciled.
 function commitGovernanceWithPermit(revision,head,transitionText,receiptText,envelopeText,keyHex,permit,...sources){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const {prior}=current(revision,head),m=guarded(prior,sources);permittedTransition(prior,transitionText);
 const j=openThresholdRecoveryGovernance(sources[0],ctx.c.governanceConfig);
 try{
 const r=j.commit(m.left.epoch,m.left.head,transitionText,receiptText,envelopeText,keyHex,permit);
 if(!['COMMITTED_KEY_ROTATION_EVIDENCE_ONLY','COMMITTED_GOVERNANCE_ROSTER_EVIDENCE_ONLY','COMMITTED_TERMINAL_REVOCATION_EVIDENCE_ONLY'].includes(r.state))return deny('GOVERNANCE_COMMIT_UNVERIFIED');
 return {...r,custodyRevision:revision,custodyHead:head,requiresNewComparison:true,authorization:'DENY'};
 }finally{j.close();}
 },true);}catch{return deny('GOVERNANCE_GATE_FAILURE');}}
 function commitGovernance(revision,head,transitionText,receiptText,envelopeText,keyHex,...sources){return commitGovernanceWithPermit(revision,head,transitionText,receiptText,envelopeText,keyHex,null,...sources);}
 function verifyRecovery(revision,head,envelopeText,keyHex,...sources){try{gate();return tx(()=>{
 const {prior}=current(revision,head),m=guarded(prior,sources),j=openThresholdRecoveryGovernance(sources[0],ctx.c.governanceConfig,false,true);
 try{
 const r=j.verifyRecovery(m.left.epoch,m.left.head,envelopeText,keyHex);
 if(r.state!=='VERIFIED_GOVERNED_RECOVERY_EVIDENCE_ONLY')return deny('RECOVERY_UNVERIFIED');
 return {...r,state:'VERIFIED_QUARANTINE_GATED_RECOVERY_EVIDENCE_ONLY',custodyRevision:revision,custodyHead:head,authorization:'DENY'};
 }finally{j.close();}
 });}catch{return deny('RECOVERY_GATE_FAILURE');}}
 function previewGovernance(revision,head,transitionText,receiptText,...sources){try{gate();return tx(()=>{
 const {prior}=current(revision,head),m=guarded(prior,sources);permittedTransition(prior,transitionText);
 const j=openThresholdRecoveryGovernance(sources[0],ctx.c.governanceConfig,false,true);
 try{
 const r=j.previewSignedTransition(m.left.epoch,m.left.head,transitionText,receiptText);
 if(r.state!=='VERIFIED_SIGNED_TRANSITION_EVIDENCE_ONLY')return deny('TRANSITION_UNVERIFIED');
 return {...r,state:'VERIFIED_GATED_TRANSITION_INTENT_EVIDENCE_ONLY',custodyIdentity:ctx.identity,custodyRevision:revision,custodyHead:head,authorization:'DENY'};
 }finally{j.close();}
 });}catch{return deny('GOVERNANCE_PREVIEW_FAILURE');}}
 return Object.freeze({identity:ctx.identity,genesis:ctx.genesis,prepare,commit,inspect,commitGovernance,commitGovernanceWithPermit,verifyRecovery,previewGovernance,close:()=>db.close()});
}
