// v58 independent recovery witness succession and external retained floors; CI evidence only.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {context as recoveryContext,verifyPortableRecoveryCustody} from './registry-pin-portable-recovery-custody-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const bounded=n=>Number.isSafeInteger(n)&&n>=0&&n<=100;
const deny=()=>({state:'DENY',reason:'RECOVERY_WITNESS_VERIFICATION_FAILURE',authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function schema(o,fields){return o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===fields;}
function roster(list){
 if(!Array.isArray(list)||list.length!==2)throw Error('ROSTER_SIZE');
 const r=new Map();let previous='';
 for(const a of list){
 if(!schema(a,'pem,pin')||!hex(a.pin)||a.pin<=previous)throw Error('ROSTER_CONTEXT');
 const k=createPublicKey(a.pem);
 if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==a.pin)throw Error('KEY_PIN');
 r.set(a.pin,k);previous=a.pin;
 }return r;
}
function votes(r,p,list){
 if(!Array.isArray(list)||list.length!==2)throw Error('SIGNATURE_COUNT');
 for(const [n,pin] of [...r.keys()].entries()){
 const v=list[n];if(!schema(v,'pin,signature')||v.pin!==pin||typeof v.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(v.signature))throw Error('SIGNER');
 const b=Buffer.from(v.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==v.signature||!verify('sha256',Buffer.from(p),{key:r.get(pin),dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');
 }
}
function context(configText){
 const c=parse(configText,524288);
 if(!schema(c,'governanceConfig,reservedPins,witnessKeys')||!Array.isArray(c.reservedPins)||c.reservedPins.length>4096||c.reservedPins.some((p,n)=>!hex(p)||n>0&&p<=c.reservedPins[n-1]))throw Error('CONFIG_CONTEXT');
 const recovery=recoveryContext(c.governanceConfig),blocked=new Set(c.reservedPins),initial=roster(c.witnessKeys);
 // Include pinned role material in the nested governance configuration, not just the supplied reserve.
 function collect(x,depth=0){
 if(depth>32)throw Error('CONFIG_DEPTH');
 if(typeof x==='string'&&x.startsWith('{')){collect(parse(x,262144),depth+1);return;}
 if(!x||typeof x!=='object')return;
 for(const [k,v] of Object.entries(x)){
 if(/pin$|commitment$/i.test(k)&&hex(v))blocked.add(v);
 else if(typeof v==='object'||typeof v==='string'&&v.startsWith('{'))collect(v,depth+1);
 }
 }
 const governance=parse(c.governanceConfig,262144);
 if(Object.hasOwn(governance.writerPolicy,'recoveryWitnessKeys')){
 if(!exact(governance.writerPolicy.recoveryWitnessKeys,c.witnessKeys)||c.reservedPins.length!==0)throw Error('PINNED_WITNESS_CONFIG');
 delete governance.writerPolicy.recoveryWitnessKeys;
 }
 collect(governance);
 if([...initial.keys()].some(p=>blocked.has(p)))throw Error('ROLE_CONFLICT');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-WITNESS-IDENTITY-V58',recovery.identity,hash(configText),...initial.keys()]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-WITNESS-GENESIS-V58',identity]));
 return {c,recovery,blocked,initial,identity,genesis};
}
function history(ctx,text){
 const bundle=parse(text,2*1024*1024),last=bundle?.records?.at(-1);
 if(!last)throw Error('CHECKPOINT_REQUIRED');
 const v=verifyPortableRecoveryCustody(ctx.c.governanceConfig,text,last.revision,last.head);
 if(v.state!=='VERIFIED_PORTABLE_RECOVERY_CUSTODY_EVIDENCE_ONLY')throw Error('RECOVERY_HISTORY');
 return {v,heads:[ctx.recovery.genesis,...bundle.records.map(r=>r.head)]};
}
function transition(ctx,prior,nextList){
 const next=roster(nextList),pins=[...next.keys()];
 if(prior.epoch>=100||exact(pins,[...prior.active.keys()])||pins.some(p=>ctx.blocked.has(p)||prior.used.has(p)&&!prior.active.has(p)))throw Error('ROSTER_REUSE');
 const epoch=prior.epoch+1,payload=JSON.stringify(['PALACO-CITADEL-RECOVERY-WITNESS-SUCCESSION-V58',ctx.identity,epoch,prior.head,[...prior.active.keys()],pins]);
 return {next,epoch,payload,oldPayload:JSON.stringify(['PALACO-CITADEL-RECOVERY-WITNESS-INCUMBENT-V58',payload]),newPayload:JSON.stringify(['PALACO-CITADEL-RECOVERY-WITNESS-SUCCESSOR-V58',payload])};
}
function succession(ctx,text){
 const list=parse(text,2*1024*1024);if(!Array.isArray(list)||list.length>100)throw Error('ROSTER_HISTORY');
 let prior={epoch:0,head:ctx.genesis,active:ctx.initial,used:new Set(ctx.initial.keys())};const heads=[ctx.genesis];
 for(const r of list){
 if(!schema(r,'current,next,successor'))throw Error('SUCCESSION_CONTEXT');
 const t=transition(ctx,prior,r.next);votes(prior.active,t.oldPayload,r.current);votes(t.next,t.newPayload,r.successor);
 prior={epoch:t.epoch,head:hash(JSON.stringify([t.payload,r.current,r.successor])),active:t.next,used:new Set([...prior.used,...t.next.keys()])};heads.push(prior.head);
 }
 return {...prior,heads};
}
function request(ctx,h,s,e){
 if(!schema(e,'minimumHead,minimumRevision,minimumRosterEpoch,minimumRosterHead,nonce,rosterEpoch,rosterHead')||!hex(e.nonce)||!hex(e.minimumHead)||!hex(e.minimumRosterHead)||!bounded(e.minimumRevision)||!bounded(e.minimumRosterEpoch)||h.heads[e.minimumRevision]!==e.minimumHead||s.heads[e.minimumRosterEpoch]!==e.minimumRosterHead||e.rosterEpoch!==s.epoch||e.rosterHead!==s.head)throw Error('EXTERNAL_FLOOR');
 const v=h.v,m=v.manifest,payload=JSON.stringify(['PALACO-CITADEL-RECOVERY-WITNESS-FRESHNESS-V58',ctx.identity,e.nonce,e.minimumRevision,e.minimumHead,e.minimumRosterEpoch,e.minimumRosterHead,s.epoch,s.head,v.identity,v.revision,v.head,v.bundleDigest,m.governanceIdentity,m.epoch,m.governanceHead,m.fenceDigest]);
 return {payload,identity:ctx.identity,recoveryIdentity:v.identity,revision:v.revision,head:v.head,bundleDigest:v.bundleDigest,governanceIdentity:m.governanceIdentity,governanceEpoch:m.epoch,governanceHead:m.governanceHead,fenceDigest:m.fenceDigest,rosterEpoch:s.epoch,rosterHead:s.head,activePins:[...s.active.keys()],retiredPins:[...s.used].filter(p=>!s.active.has(p)),authorization:'DENY'};
}
export function inspectRecoveryWitnessRoster(configText,rosterText){
 try{gate();const ctx=context(configText),s=succession(ctx,rosterText);return {state:'VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY',identity:ctx.identity,epoch:s.epoch,head:s.head,activePins:[...s.active.keys()],retiredPins:[...s.used].filter(p=>!s.active.has(p)),authorization:'DENY'};}catch{return deny();}
}
export function prepareRecoveryWitnessSuccession(configText,rosterText,next){
 try{gate();const ctx=context(configText),s=succession(ctx,rosterText),t=transition(ctx,s,next);return {state:'PREPARED_RECOVERY_WITNESS_SUCCESSION_EVIDENCE_ONLY',identity:ctx.identity,epoch:t.epoch,previous:s.head,oldPayload:t.oldPayload,newPayload:t.newPayload,authorization:'DENY'};}catch{return deny();}
}
export function prepareRecoveryWitnessProof(configText,bundleText,rosterText,expected){
 try{gate();const ctx=context(configText),h=history(ctx,bundleText),s=succession(ctx,rosterText);return {state:'PREPARED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY',...request(ctx,h,s,expected)};}catch{return deny();}
}
export function verifyRecoveryWitnessProof(configText,bundleText,rosterText,expected,receiptText){
 try{gate();const ctx=context(configText),h=history(ctx,bundleText),s=succession(ctx,rosterText),p=request(ctx,h,s,expected),r=parse(receiptText,4096);
 if(!schema(r,'signatures'))throw Error('RECEIPT');votes(s.active,p.payload,r.signatures);
 return {state:'VERIFIED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY',...p,receiptDigest:hash(receiptText)};
 }catch{return deny();}
}
