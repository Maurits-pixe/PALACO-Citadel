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
 const rotating=c?.rotateAnchor===true,emergency=rotating&&Object.hasOwn(c,'emergencyKeys'),tribunalRotation=emergency&&c.rotateTribunal===true;
 if(!schema(c,rotating?(emergency?(tribunalRotation?'anchor,emergencyKeys,governanceConfig,rotateAnchor,rotateTribunal':'anchor,emergencyKeys,governanceConfig,rotateAnchor'):'anchor,governanceConfig,rotateAnchor'):'anchor,governanceConfig')||!schema(c.anchor,'pem,pin')||!hex(c.anchor.pin))throw Error('CONFIG_CONTEXT');
 const key=anchorKey(c.anchor);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==c.anchor.pin)throw Error('KEY_PIN');
 const blocked=new Set();
 // Reject reuse of the anchor as any configured governance, writer or witness role.
 function collect(x,depth=0){
 if(depth>32)throw Error('CONFIG_DEPTH');
 if(typeof x==='string'&&x.startsWith('{')){collect(parse(x,262144),depth+1);return;}
 if(!x||typeof x!=='object')return;
 for(const [k,v] of Object.entries(x)){
 if(/pin$|commitment$/i.test(k)&&hex(v))blocked.add(v);
 if(typeof v==='object'||typeof v==='string'&&v.startsWith('{'))collect(v,depth+1);
 }
 }
 const governance=parse(c.governanceConfig,262144);
 if(Object.hasOwn(governance.writerPolicy??{},'externalAnchorPolicy')){
 const pinned=governance.writerPolicy.externalAnchorPolicy;
 if(!exact(pinned,{anchor:c.anchor,emergencyKeys:c.emergencyKeys,rotateAnchor:c.rotateAnchor,rotateTribunal:c.rotateTribunal}))throw Error('PINNED_EXTERNAL_POLICY');
 delete governance.writerPolicy.externalAnchorPolicy;
 }
 collect(governance);if(blocked.has(c.anchor.pin))throw Error('ANCHOR_ROLE_CONFLICT');
 const emergencyKeys=new Map();
 if(emergency){
 if(!Array.isArray(c.emergencyKeys)||c.emergencyKeys.length!==3)throw Error('EMERGENCY_POLICY');
 let previous='';
 for(const a of c.emergencyKeys){
 const key=anchorKey(a);
 if(a.pin<=previous||a.pin===c.anchor.pin||blocked.has(a.pin))throw Error('EMERGENCY_ROLE_CONFLICT');
 emergencyKeys.set(a.pin,key);blocked.add(a.pin);previous=a.pin;
 }
 }
 const config=pinnedRecoveryWitnessConfig(c.governanceConfig),r=inspectRecoveryWitnessRoster(config,'[]'),recovery=recoveryContext(c.governanceConfig);
 if(r.state!=='VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY')throw Error('WITNESS_CONTEXT');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-IDENTITY-V60',hash(configText),recovery.identity,r.identity,c.anchor.pin,...(rotating?['PALACO-CITADEL-ROTATING-EXTERNAL-ANCHOR-V61']:[]),...(emergency?['PALACO-CITADEL-EMERGENCY-ANCHOR-POLICY-V62',...emergencyKeys.keys()]:[]),...(tribunalRotation?['PALACO-CITADEL-TRIBUNAL-SUCCESSION-POLICY-V63']:[])]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-GENESIS-V60',identity]));
 return {config,key,pin:c.anchor.pin,initialAnchor:c.anchor,blocked,rotating,emergencyKeys,initialTribunal:c.emergencyKeys??[],tribunalRotation,identity,genesis,recovery,rootRoster:r};
}
function root(ctx){return {sequence:0,head:ctx.genesis,floor:{minimumRevision:0,minimumHead:ctx.recovery.genesis,minimumRosterEpoch:0,minimumRosterHead:ctx.rootRoster.head},last:null,anchor:ctx.initialAnchor,anchorPins:[ctx.pin],anchorEpoch:0,tribunal:ctx.initialTribunal,tribunalPins:[...ctx.emergencyKeys.keys()],tribunalEpoch:0};}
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
 if(v.state!=='VERIFIED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY'||v.recoveryIdentity!==ctx.recovery.identity||v.identity!==ctx.rootRoster.identity||[...v.activePins,...v.retiredPins].some(p=>prior.anchorPins.includes(p)||prior.tribunalPins.includes(p)))throw Error('WITNESS_PROOF');
 const next={minimumRevision:v.revision,minimumHead:v.head,minimumRosterEpoch:v.rosterEpoch,minimumRosterHead:v.rosterHead};
 const payload=JSON.stringify(['PALACO-CITADEL-EXTERNAL-RECOVERY-ANCHOR-RECEIPT-V60',ctx.identity,prior.anchor.pin,i.sequence,i.previous,i.token,i.c.expected.nonce,hash(i.text),v.identity,v.recoveryIdentity,v.bundleDigest,hash(rosterText),hash(witnessReceipt),v.governanceIdentity,v.governanceEpoch,v.governanceHead,v.fenceDigest,next]);
 return {v,next,payload};
}
function anchorKey(a){
 if(!schema(a,'pem,pin')||!hex(a.pin))throw Error('KEY_PIN');
 const key=createPublicKey(a.pem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==a.pin)throw Error('KEY_PIN');
 return key;
}
function sig(key,payload,signature){
 if(typeof signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(signature))throw Error('ANCHOR_SIGNATURE');
 const b=Buffer.from(signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==signature||!verify('sha256',Buffer.from(payload),{key,dsaEncoding:'ieee-p1363'},b))throw Error('ANCHOR_SIGNATURE');
}
function rotation(ctx,prior,i,e,next){
 if(!ctx.rotating||prior.anchorEpoch>=100)throw Error('ROTATION_POLICY');
 const key=anchorKey(next);
 if(ctx.blocked.has(next.pin)||prior.tribunalPins.includes(next.pin)||prior.anchorPins.includes(next.pin)||[...e.v.activePins,...e.v.retiredPins].includes(next.pin))throw Error('ANCHOR_ROLE_CONFLICT');
 const epoch=prior.anchorEpoch+1;
 const payload=JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-SUCCESSION-V61',ctx.identity,epoch,i.sequence,i.previous,i.token,prior.anchor.pin,next.pin,hash(e.payload)]);
 return {key,epoch,next,payload,oldPayload:JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-INCUMBENT-V61',payload]),newPayload:JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-SUCCESSOR-V61',payload]),anchorPayload:JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-ROTATED-RECEIPT-V61',e.payload,payload])};
}
function emergencyRotation(ctx,prior,i,e,next,reason){
 if(prior.tribunal.length!==3||!['KEY_LOST','KEY_COMPROMISED','KEY_UNAVAILABLE'].includes(reason))throw Error('EMERGENCY_POLICY');
 const t=rotation(ctx,prior,i,e,next);
 const payload=JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-EMERGENCY-V62',ctx.identity,t.epoch,i.sequence,i.previous,i.token,prior.anchor.pin,next.pin,reason,hash(e.payload),prior.tribunal.map(k=>k.pin)]);
 return {...t,reason,approvalPayload:JSON.stringify(['PALACO-CITADEL-EMERGENCY-QUORUM-V62',payload]),acceptancePayload:JSON.stringify(['PALACO-CITADEL-EMERGENCY-SUCCESSOR-V62',payload]),anchorPayload:JSON.stringify(['PALACO-CITADEL-EMERGENCY-TERMINAL-V62',e.payload,payload])};
}
function tribunalTransition(ctx,prior,i,e,next){
 if(!ctx.tribunalRotation||prior.tribunal.length!==3||prior.tribunalEpoch>=100||!Array.isArray(next)||next.length!==3)throw Error('TRIBUNAL_POLICY');
 const oldPins=prior.tribunal.map(a=>a.pin),pins=[];
 for(const a of next){
 anchorKey(a);
 if(pins.length&&a.pin<=pins.at(-1)||prior.anchorPins.includes(a.pin)||[...e.v.activePins,...e.v.retiredPins].includes(a.pin)||!oldPins.includes(a.pin)&&(ctx.blocked.has(a.pin)||prior.tribunalPins.includes(a.pin)))throw Error('TRIBUNAL_ROLE_CONFLICT');
 pins.push(a.pin);
 }
 if(exact(pins,oldPins))throw Error('TRIBUNAL_NO_CHANGE');
 const epoch=prior.tribunalEpoch+1,payload=JSON.stringify(['PALACO-CITADEL-TRIBUNAL-SUCCESSION-V63',ctx.identity,epoch,i.sequence,i.previous,i.token,prior.anchor.pin,oldPins,pins,hash(e.payload)]);
 return {epoch,next,payload,oldPayload:JSON.stringify(['PALACO-CITADEL-TRIBUNAL-INCUMBENTS-V63',payload]),newPayload:JSON.stringify(['PALACO-CITADEL-TRIBUNAL-SUCCESSORS-V63',payload]),anchorPayload:JSON.stringify(['PALACO-CITADEL-TRIBUNAL-TERMINAL-V63',e.payload,payload])};
}
function tribunalVotes(roster,payload,approvals){
 if(!Array.isArray(approvals)||approvals.length!==3)throw Error('TRIBUNAL_QUORUM');
 for(const [n,a] of roster.entries()){
 const v=approvals[n];if(!schema(v,'pin,signature')||v.pin!==a.pin)throw Error('TRIBUNAL_SIGNER');
 sig(anchorKey(a),payload,v.signature);
 }
}
function authenticate(ctx,prior,i,e,receiptText){
 const r=parse(receiptText,4096),tribunal={tribunal:prior.tribunal,tribunalPins:prior.tribunalPins,tribunalEpoch:prior.tribunalEpoch};
 if(schema(r,'signature,tribunalSuccession')){
 const x=r.tribunalSuccession;
 if(!schema(x,'current,next,successor'))throw Error('TRIBUNAL_RECEIPT');
 const t=tribunalTransition(ctx,prior,i,e,x.next);
 tribunalVotes(prior.tribunal,t.oldPayload,x.current);tribunalVotes(t.next,t.newPayload,x.successor);
 sig(anchorKey(prior.anchor),t.anchorPayload,r.signature);
 return {head:hash(JSON.stringify([t.anchorPayload,x.current,x.successor,r.signature])),anchor:prior.anchor,anchorPins:prior.anchorPins,anchorEpoch:prior.anchorEpoch,tribunal:t.next,tribunalPins:[...new Set([...prior.tribunalPins,...t.next.map(a=>a.pin)])],tribunalEpoch:t.epoch};
 }
 if(schema(r,'signature')){
 sig(anchorKey(prior.anchor),e.payload,r.signature);
 return {...tribunal,head:hash(JSON.stringify([e.payload,r.signature])),anchor:prior.anchor,anchorPins:prior.anchorPins,anchorEpoch:prior.anchorEpoch};
 }
 if(schema(r,'emergency,signature')){
 const x=r.emergency;
 if(!schema(x,'approvals,next,reason,successorSignature')||!Array.isArray(x.approvals)||x.approvals.length!==3)throw Error('EMERGENCY_QUORUM');
 const t=emergencyRotation(ctx,prior,i,e,x.next,x.reason);
 for(const [n,key] of prior.tribunal.entries()){
 const pin=key.pin;
 const a=x.approvals[n];
 if(!schema(a,'pin,signature')||a.pin!==pin)throw Error('EMERGENCY_SIGNER');
 sig(anchorKey(key),t.approvalPayload,a.signature);
 }
 sig(t.key,t.acceptancePayload,x.successorSignature);sig(t.key,t.anchorPayload,r.signature);
 return {...tribunal,head:hash(JSON.stringify([t.anchorPayload,x.approvals,x.successorSignature,r.signature])),anchor:t.next,anchorPins:[...prior.anchorPins,t.next.pin],anchorEpoch:t.epoch};
 }
 if(!schema(r,'signature,succession')||!schema(r.succession,'currentSignature,next,successorSignature'))throw Error('ANCHOR_RECEIPT');
 const t=rotation(ctx,prior,i,e,r.succession.next);
 sig(anchorKey(prior.anchor),t.oldPayload,r.succession.currentSignature);
 sig(t.key,t.newPayload,r.succession.successorSignature);
 sig(t.key,t.anchorPayload,r.signature);
 return {...tribunal,head:hash(JSON.stringify([t.anchorPayload,r.succession.currentSignature,r.succession.successorSignature,r.signature])),anchor:t.next,anchorPins:[...prior.anchorPins,t.next.pin],anchorEpoch:t.epoch};
}
function size(r){return Buffer.byteLength(r.challenge)+Buffer.byteLength(r.bundle)+Buffer.byteLength(r.roster)+Buffer.byteLength(r.witnessReceipt)+Buffer.byteLength(r.anchorReceipt);}
function replay(ctx,rows){
 let prior=root(ctx),bytes=0;const nonces=new Set();
 for(const r of rows){
 if(!schema(r,'anchorReceipt,bundle,challenge,head,roster,sequence,witnessReceipt')||(bytes+=size(r))>MAX)throw Error('LEDGER_LIMIT');
 const i=challenge(ctx,prior,r.challenge),e=evidence(ctx,prior,i,r.bundle,r.roster,r.witnessReceipt),terminal=authenticate(ctx,prior,i,e,r.anchorReceipt),head=terminal.head;
 if(r.sequence!==i.sequence||r.head!==head||nonces.has(i.c.expected.nonce))throw Error('LEDGER_CONFLICT');
 nonces.add(i.c.expected.nonce);prior={...terminal,sequence:i.sequence,head,floor:e.next,last:{nonce:i.c.expected.nonce,token:i.token,governanceIdentity:e.v.governanceIdentity,governanceEpoch:e.v.governanceEpoch,governanceHead:e.v.governanceHead,fenceDigest:e.v.fenceDigest,bundleDigest:e.v.bundleDigest}};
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
 if(r.state!=='VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY'||[...r.activePins,...r.retiredPins].some(p=>s.prior.anchorPins.includes(p)||s.prior.tribunalPins.includes(p)))throw Error('ROSTER_CONTEXT');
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
 function prepareRotation(sequence,head,token,bundleText,rosterText,witnessReceipt,nextAnchor){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)throw Error('PENDING_REQUIRED');
 const e=evidence(ctx,s.prior,i,bundleText,rosterText,witnessReceipt),t=rotation(ctx,s.prior,i,e,nextAnchor);
 return {state:'PREPARED_EXTERNAL_ANCHOR_SUCCESSION_EVIDENCE_ONLY',...describe(i),anchorEpoch:t.epoch,oldPayload:t.oldPayload,newPayload:t.newPayload,anchorPayload:t.anchorPayload,nextAnchor:t.next};
 });}catch{return deny('ROTATION_PREPARE_FAILURE');}}
 function prepareEmergencyRecovery(sequence,head,token,bundleText,rosterText,witnessReceipt,nextAnchor,reason){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)throw Error('PENDING_REQUIRED');
 const e=evidence(ctx,s.prior,i,bundleText,rosterText,witnessReceipt),t=emergencyRotation(ctx,s.prior,i,e,nextAnchor,reason);
 return {state:'PREPARED_EXTERNAL_ANCHOR_EMERGENCY_EVIDENCE_ONLY',...describe(i),anchorEpoch:t.epoch,reason:t.reason,nextAnchor:t.next,approvalPayload:t.approvalPayload,acceptancePayload:t.acceptancePayload,anchorPayload:t.anchorPayload};
 });}catch{return deny('EMERGENCY_PREPARE_FAILURE');}}
 function prepareTribunalSuccession(sequence,head,token,bundleText,rosterText,witnessReceipt,nextTribunal){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)throw Error('PENDING_REQUIRED');
 const e=evidence(ctx,s.prior,i,bundleText,rosterText,witnessReceipt),t=tribunalTransition(ctx,s.prior,i,e,nextTribunal);
 return {state:'PREPARED_TRIBUNAL_SUCCESSION_EVIDENCE_ONLY',...describe(i),tribunalEpoch:t.epoch,nextTribunal:t.next,oldPayload:t.oldPayload,newPayload:t.newPayload,anchorPayload:t.anchorPayload};
 });}catch{return deny('TRIBUNAL_PREPARE_FAILURE');}}
 function consume(sequence,head,token,bundleText,rosterText,witnessReceipt,anchorReceipt){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i)throw Error('PENDING_REQUIRED');
 const e=evidence(ctx,s.prior,i,bundleText,rosterText,witnessReceipt),terminal=authenticate(ctx,s.prior,i,e,anchorReceipt),next=terminal.head;
 const row={sequence:i.sequence,challenge:i.text,bundle:bundleText,roster:rosterText,witnessReceipt,anchorReceipt,head:next};
 if(s.bytes+size(row)>MAX)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO external_recovery_v60_records VALUES(?,?,?,?,?,?,?)').run(row.sequence,row.challenge,row.bundle,row.roster,row.witnessReceipt,row.anchorReceipt,row.head);
 db.prepare('DELETE FROM external_recovery_v60_pending WHERE singleton=1').run();
 return {state:'COMMITTED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY',...describe(i),head:next,floor:e.next,anchorEpoch:terminal.anchorEpoch,activeAnchorPin:terminal.anchor.pin,retiredAnchorPins:terminal.anchorPins.filter(p=>p!==terminal.anchor.pin),tribunalEpoch:terminal.tribunalEpoch,activeTribunalPins:terminal.tribunal.map(a=>a.pin),retiredTribunalPins:terminal.tribunalPins.filter(p=>!terminal.tribunal.some(a=>a.pin===p)),receiptDigest:hash(anchorReceipt),pendingToken:null};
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
 return Object.freeze({identity,genesis,issue,prepareReceipt,prepareRotation,prepareEmergencyRecovery,prepareTribunalSuccession,consume,inspect,exportHistory,close:()=>db.close()});
}
