// v60 CI-only external recovery anchor journal; no source writes or authorization.
import {createHash,createPublicKey,randomBytes,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {inspectRecoveryWitnessRoster,prepareRecoveryWitnessProof,verifyRecoveryWitnessProof} from './registry-pin-recovery-witness-succession-ci.mjs';
import {context as recoveryContext} from './registry-pin-portable-recovery-custody-ci.mjs';
import {pinnedRecoveryWitnessConfig} from './registry-pin-recovery-execution-witness-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const bounded=n=>Number.isSafeInteger(n)&&n>=0&&n<=100;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX=64*1024*1024,PROOF=2*1024*1024;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function schema(o,fields){return o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===fields;}
function fileId(path){const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('JOURNAL_TYPE');return s.dev+':'+s.ino;}
function context(configText){
 const c=parse(configText,524288);
 if(!schema(c,'anchor,governanceConfig')||!schema(c.anchor,'pem,pin')||!hex(c.anchor.pin))throw Error('CONFIG_CONTEXT');
 const key=createPublicKey(c.anchor.pem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==c.anchor.pin)throw Error('KEY_PIN');
 // Reject reuse of the anchor as any configured governance, writer or witness role.
 function collect(x,depth=0){
 if(depth>32)throw Error('CONFIG_DEPTH');
 if(typeof x==='string'&&x.startsWith('{')){collect(parse(x,262144),depth+1);return;}
 if(!x||typeof x!=='object')return;
 for(const [k,v] of Object.entries(x)){
 if(/pin$|commitment$/i.test(k)&&v===c.anchor.pin)throw Error('ANCHOR_ROLE_CONFLICT');
 if(typeof v==='object'||typeof v==='string'&&v.startsWith('{'))collect(v,depth+1);
 }
 }
 collect(parse(c.governanceConfig,262144));
 const config=pinnedRecoveryWitnessConfig(c.governanceConfig),r=inspectRecoveryWitnessRoster(config,'[]'),recovery=recoveryContext(c.governanceConfig);
 if(r.state!=='VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY')throw Error('WITNESS_CONTEXT');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-IDENTITY-V60',hash(configText),recovery.identity,r.identity,c.anchor.pin]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-GENESIS-V60',identity]));
 return {config,key,pin:c.anchor.pin,identity,genesis,recovery,rootRoster:r};
}
function root(ctx){return {sequence:0,head:ctx.genesis,floor:{minimumRevision:0,minimumHead:ctx.recovery.genesis,minimumRosterEpoch:0,minimumRosterHead:ctx.rootRoster.head},last:null};}
function challenge(ctx,prior,text){
 const c=parse(text,4096);
 if(!schema(c,'bundleDigest,entropy,expected,rosterDigest')||![c.bundleDigest,c.entropy,c.rosterDigest].every(hex)||prior.sequence>=100||!schema(c.expected,'minimumHead,minimumRevision,minimumRosterEpoch,minimumRosterHead,nonce,rosterEpoch,rosterHead'))throw Error('CHALLENGE_CONTEXT');
 const e=c.expected,f=prior.floor;
 if(e.minimumRevision!==f.minimumRevision||e.minimumHead!==f.minimumHead||e.minimumRosterEpoch!==f.minimumRosterEpoch||e.minimumRosterHead!==f.minimumRosterHead||!bounded(e.rosterEpoch)||e.rosterEpoch<f.minimumRosterEpoch||!hex(e.rosterHead))throw Error('FLOOR_CONTEXT');
 const sequence=prior.sequence+1;
 const nonce=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-NONCE-V60',ctx.identity,sequence,prior.head,c.entropy,c.bundleDigest,c.rosterDigest,e.minimumRevision,e.minimumHead,e.minimumRosterEpoch,e.minimumRosterHead,e.rosterEpoch,e.rosterHead]));
 if(e.nonce!==nonce)throw Error('NONCE_CONTEXT');
 const token=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-CHALLENGE-V60',ctx.identity,sequence,prior.head,hash(text)]));
 return {c,text,token,sequence,previous:prior.head};
}
function evidence(ctx,prior,i,bundleText,rosterText,witnessReceipt){
 parse(bundleText,PROOF);parse(rosterText,PROOF);parse(witnessReceipt,4096);
 if(hash(bundleText)!==i.c.bundleDigest||hash(rosterText)!==i.c.rosterDigest)throw Error('CHALLENGE_SUBSTITUTION');
 const v=verifyRecoveryWitnessProof(ctx.config,bundleText,rosterText,i.c.expected,witnessReceipt);
 if(v.state!=='VERIFIED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY'||v.recoveryIdentity!==ctx.recovery.identity||v.identity!==ctx.rootRoster.identity||[...v.activePins,...v.retiredPins].includes(ctx.pin))throw Error('WITNESS_PROOF');
 const next={minimumRevision:v.revision,minimumHead:v.head,minimumRosterEpoch:v.rosterEpoch,minimumRosterHead:v.rosterHead};
 const payload=JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-RECEIPT-V60',ctx.identity,ctx.pin,i.sequence,i.previous,i.token,i.c.expected.nonce,hash(i.text),v.identity,v.recoveryIdentity,v.bundleDigest,hash(rosterText),hash(witnessReceipt),v.governanceIdentity,v.governanceEpoch,v.governanceHead,v.fenceDigest,next]);
 return {v,next,payload};
}
function authenticate(ctx,payload,receiptText){
 const r=parse(receiptText,4096);
 if(!schema(r,'signature')||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('ANCHOR_RECEIPT');
 const b=Buffer.from(r.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(payload),{key:ctx.key,dsaEncoding:'ieee-p1363'},b))throw Error('ANCHOR_SIGNATURE');
 return hash(JSON.stringify([payload,r.signature]));
}
function size(r){return Buffer.byteLength(r.challenge)+Buffer.byteLength(r.bundle)+Buffer.byteLength(r.roster)+Buffer.byteLength(r.witnessReceipt)+Buffer.byteLength(r.anchorReceipt);}
function replay(ctx,rows){
 let prior=root(ctx),bytes=0;const nonces=new Set();
 for(const r of rows){
 if(!schema(r,'anchorReceipt,bundle,challenge,head,roster,sequence,witnessReceipt')||(bytes+=size(r))>MAX)throw Error('LEDGER_LIMIT');
 const i=challenge(ctx,prior,r.challenge),e=evidence(ctx,prior,i,r.bundle,r.roster,r.witnessReceipt),head=authenticate(ctx,e.payload,r.anchorReceipt);
 if(r.sequence!==i.sequence||r.head!==head||nonces.has(i.c.expected.nonce))throw Error('LEDGER_CONFLICT');
 nonces.add(i.c.expected.nonce);prior={sequence:i.sequence,head,floor:e.next,last:{nonce:i.c.expected.nonce,token:i.token,governanceIdentity:e.v.governanceIdentity,governanceEpoch:e.v.governanceEpoch,governanceHead:e.v.governanceHead,fenceDigest:e.v.fenceDigest,bundleDigest:e.v.bundleDigest}};
 }
 return {prior,bytes,nonces};
}
export function verifyExternalRecoveryAnchorHistory(configText,historyText,sequence,head){
 try{gate();const ctx=context(configText),h=parse(historyText,MAX);
 if(!schema(h,'identity,records,schema')||h.schema!=='palaco-external-recovery-anchor-v60'||h.identity!==ctx.identity||!Array.isArray(h.records)||!h.records.length||h.records.length>100)throw Error('HISTORY_CONTEXT');
 const {prior}=replay(ctx,h.records);
 if(prior.sequence!==sequence||prior.head!==head)throw Error('EXTERNAL_FLOOR');
 return {state:'VERIFIED_EXTERNAL_RECOVERY_ANCHOR_HISTORY_EVIDENCE_ONLY',...prior,identity:ctx.identity,historyDigest:hash(historyText),authorization:'DENY'};
 }catch{return deny('HISTORY_VERIFICATION_FAILURE');}
}
export function openExternalRecoveryAnchorJournal(path,configText,initialize=false,readOnly=false){
 gate();const ctx=context(configText),{identity,genesis}=ctx;
 if(typeof path!=='string'||!path||path===':memory:'||typeof initialize!=='boolean'||typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('JOURNAL_CONTEXT');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE external_recovery_v60_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE external_recovery_v60_records(sequence INTEGER PRIMARY KEY,challenge TEXT NOT NULL,bundle TEXT NOT NULL,roster TEXT NOT NULL,witnessReceipt TEXT NOT NULL,anchorReceipt TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE external_recovery_v60_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),challenge TEXT NOT NULL,token TEXT NOT NULL);');db.prepare('INSERT INTO external_recovery_v60_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM external_recovery_v60_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function scan(){
 if(fileId(path)!==journalId)throw Error('JOURNAL_REPLACED');
 const ids=db.prepare('SELECT * FROM external_recovery_v60_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 const s=replay(ctx,db.prepare('SELECT * FROM external_recovery_v60_records ORDER BY sequence').iterate()),ps=db.prepare('SELECT * FROM external_recovery_v60_pending LIMIT 2').all();
 if(ps.length>1)throw Error('PENDING_CARDINALITY');
 const pending=ps.length?challenge(ctx,s.prior,ps[0].challenge):null;
 if(pending&&(ps[0].singleton!==1||ps[0].token!==pending.token||s.nonces.has(pending.c.expected.nonce)||s.bytes+Buffer.byteLength(pending.text)>MAX))throw Error('PENDING_CONFLICT');
 return {...s,pending};
 }
 function current(sequence,head,token){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||(s.pending?.token??null)!==token)throw Error('EXTERNAL_FLOOR');return s;}
 function describe(i){return {sequence:i.sequence,previous:i.previous,token:i.token,expected:i.c.expected,bundleDigest:i.c.bundleDigest,rosterDigest:i.c.rosterDigest,identity,authorization:'DENY'};}
 function issue(sequence,head,token,bundleText,rosterText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token);parse(bundleText,PROOF);parse(rosterText,PROOF);
 const bd=hash(bundleText),rd=hash(rosterText);
 const r=inspectRecoveryWitnessRoster(ctx.config,rosterText);
 if(r.state!=='VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY'||[...r.activePins,...r.retiredPins].includes(ctx.pin))throw Error('ROSTER_CONTEXT');
 let i=s.pending;
 if(i){if(i.c.bundleDigest!==bd||i.c.rosterDigest!==rd)throw Error('PENDING_CONFLICT');}
 else{
 const entropy=randomBytes(32).toString('hex'),f=s.prior.floor;
 const nonce=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-NONCE-V60',identity,sequence+1,head,entropy,bd,rd,f.minimumRevision,f.minimumHead,f.minimumRosterEpoch,f.minimumRosterHead,r.epoch,r.head]));
 i=challenge(ctx,s.prior,JSON.stringify({bundleDigest:bd,entropy,expected:{...f,nonce,rosterEpoch:r.epoch,rosterHead:r.head},rosterDigest:rd}));
 if(s.nonces.has(nonce)||s.bytes+Buffer.byteLength(i.text)>MAX)throw Error('LEDGER_LIMIT');
 }
 const p=prepareRecoveryWitnessProof(ctx.config,bundleText,rosterText,i.c.expected);
 if(p.state!=='PREPARED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY')throw Error('WITNESS_REQUEST');
 if(!s.pending)db.prepare('INSERT INTO external_recovery_v60_pending VALUES(1,?,?)').run(i.text,i.token);
 return {state:'ISSUED_EXTERNAL_RECOVERY_ANCHOR_CHALLENGE_EVIDENCE_ONLY',...describe(i),witnessPayload:p.payload};
 },true);}catch{return deny('ISSUE_FAILURE');}}
 function prepareReceipt(sequence,head,token,bundleText,rosterText,witnessReceipt){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)throw Error('PENDING_REQUIRED');
 const e=evidence(ctx,s.prior,i,bundleText,rosterText,witnessReceipt);
 return {state:'PREPARED_EXTERNAL_RECOVERY_ANCHOR_RECEIPT_EVIDENCE_ONLY',...describe(i),anchorPayload:e.payload,floor:e.next};
 });}catch{return deny('RECEIPT_PREPARE_FAILURE');}}
 function consume(sequence,head,token,bundleText,rosterText,witnessReceipt,anchorReceipt){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)throw Error('PENDING_REQUIRED');
 const e=evidence(ctx,s.prior,i,bundleText,rosterText,witnessReceipt),next=authenticate(ctx,e.payload,anchorReceipt);
 const row={sequence:i.sequence,challenge:i.text,bundle:bundleText,roster:rosterText,witnessReceipt,anchorReceipt,head:next};
 if(s.bytes+size(row)>MAX)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO external_recovery_v60_records VALUES(?,?,?,?,?,?,?)').run(row.sequence,row.challenge,row.bundle,row.roster,row.witnessReceipt,row.anchorReceipt,row.head);
 db.prepare('DELETE FROM external_recovery_v60_pending WHERE singleton=1').run();
 return {state:'COMMITTED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY',...describe(i),head:next,floor:e.next,receiptDigest:hash(anchorReceipt),pendingToken:null};
 },true);}catch{return deny('CONSUME_FAILURE');}}
 function inspect(sequence,head,token){try{gate();return tx(()=>{
 const s=current(sequence,head,token);return {state:'VERIFIED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY',...s.prior,pending:s.pending?describe(s.pending):null,identity,authorization:'DENY'};
 });}catch{return deny('INSPECT_FAILURE');}}
 function exportHistory(sequence,head){try{gate();return tx(()=>{
 current(sequence,head,null);if(sequence<1)throw Error('HISTORY_REQUIRED');
 const historyText=JSON.stringify({identity,records:db.prepare('SELECT * FROM external_recovery_v60_records ORDER BY sequence').all(),schema:'palaco-external-recovery-anchor-v60'});
 if(Buffer.byteLength(historyText)>MAX)throw Error('HISTORY_LIMIT');
 return {state:'EXPORTED_EXTERNAL_RECOVERY_ANCHOR_HISTORY_EVIDENCE_ONLY',sequence,head,identity,historyText,historyDigest:hash(historyText),authorization:'DENY'};
 });}catch{return deny('EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,issue,prepareReceipt,consume,inspect,exportHistory,close:()=>db.close()});
}
