// v49 CI-only portable checkpoint chain and independently witnessed freshness.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {readPortableRevocationAnchor} from './registry-pin-portable-revocation-anchor-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const deny=()=>({state:'DENY',reason:'FRESHNESS_VERIFICATION_FAILURE',authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function publicKey(pem,pin){const k=createPublicKey(pem);if(!hex(pin)||k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==pin)throw Error('KEY_PIN');return k;}
function roster(list){
 if(!Array.isArray(list)||list.length!==2)throw Error('ROSTER_SIZE');
 const r=new Map();let previous='';
 for(const a of list){if(!a||Object.keys(a).sort().join(',')!=='pem,pin'||!hex(a.pin)||a.pin<=previous)throw Error('ROSTER_CONTEXT');r.set(a.pin,publicKey(a.pem,a.pin));previous=a.pin;}
 return r;
}
function sig(k,p,s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))throw Error('SIGNATURE');const b=Buffer.from(s,'base64url');if(b.length!==64||b.toString('base64url')!==s||!verify('sha256',Buffer.from(p),{key:k,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');}
function votes(r,p,list){if(!Array.isArray(list)||list.length!==2)throw Error('SIGNATURE_COUNT');for(const [n,pin] of [...r.keys()].entries()){const v=list[n];if(!v||Object.keys(v).sort().join(',')!=='pin,signature'||v.pin!==pin)throw Error('SIGNER');sig(r.get(pin),p,v.signature);}}
function context(text){
 const c=parse(text,65536);
 if(!c||Object.keys(c).sort().join(',')!=='anchorKeys,attestor,freshnessKeys,governanceIdentity,intentIdentity,primaryWriter,secondaryWriter'||![c.governanceIdentity,c.intentIdentity].every(hex))throw Error('CONFIG_CONTEXT');
 const anchors=roster(c.anchorKeys),freshness=roster(c.freshnessKeys),roles=[c.primaryWriter,c.secondaryWriter,c.attestor];
 for(const r of roles)if(!r||Object.keys(r).sort().join(',')!=='pem,pin')throw Error('ROLE_CONTEXT');
 const keys=roles.map(r=>publicKey(r.pem,r.pin)),pins=roles.map(r=>r.pin);
 if(new Set([...anchors.keys(),...freshness.keys(),...pins]).size!==7)throw Error('ROLE_CONFLICT');
 const anchorIdentity=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-ANCHOR-IDENTITY-V47',c.intentIdentity,...anchors.keys()]));
 const anchorGenesis=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-ANCHOR-GENESIS-V47',anchorIdentity]));
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-FRESHNESS-IDENTITY-V49',anchorIdentity,c.governanceIdentity,...pins,...freshness.keys()]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-ROSTER-GENESIS-V49',identity]));
 return {c,anchors,freshness,roles,keys,pins,anchorIdentity,anchorGenesis,identity,genesis};
}
function monotonic(a,m){
 if(m.governanceIdentity!==a.governanceIdentity||m.governanceGenesis!==a.governanceGenesis||m.custodyIdentity!==a.custodyIdentity||m.epoch<a.epoch||m.intentSequence<a.intentSequence||m.custodyRevision<a.custodyRevision||m.cancellationRevision<a.cancellationRevision||!exact(m.entries.slice(0,a.epoch),a.entries)||!a.usedPins.every(x=>m.usedPins.includes(x))||!a.witnessPins.every(x=>m.witnessPins.includes(x))||!a.revocations.every(v=>m.revocations.some(w=>exact(v,w))))throw Error('HISTORICAL_PREFIX');
 if(m.intentSequence===a.intentSequence&&m.intentHead!==a.intentHead||m.custodyRevision===a.custodyRevision&&m.custodyHead!==a.custodyHead||m.cancellationRevision===a.cancellationRevision&&m.cancellationHead!==a.cancellationHead||m.cancellationRevision>a.cancellationRevision&&m.cancellationHead===a.cancellationHead||exact(a,m))throw Error('HEAD_CONTINUITY');
}
function history(ctx,text){
 const h=parse(text,64*1024*1024);
 if(!h||Object.keys(h).sort().join(',')!=='certificates,schema'||h.schema!=='palaco-citadel-revocation-history-v49'||!Array.isArray(h.certificates)||h.certificates.length<1||h.certificates.length>100)throw Error('HISTORY_CONTEXT');
 let last=null,previous=ctx.anchorGenesis;const heads=[previous],used=new Set([...ctx.anchors.keys(),...ctx.pins]);
 for(const [n,certificate] of h.certificates.entries()){
 const r=readPortableRevocationAnchor(certificate,ctx.c.anchorKeys),m=r.manifest;
 if(r.identity!==ctx.anchorIdentity||r.revision!==n+1||r.previous!==previous||m.governanceIdentity!==ctx.c.governanceIdentity||m.intentIdentity!==ctx.c.intentIdentity||!ctx.pins.every(p=>m.usedPins.includes(p)))throw Error('CHAIN_CONTEXT');
 if(last)monotonic(last.manifest,m);
 const ancestry=[m.governanceGenesis,...m.entries.map(e=>e.head)];
 for(const v of m.revocations){
 const x=parse(v.receiptText,4096);
 if(!x||Object.keys(x).sort().join(',')!=='attestorSignature,coSignature,epoch,governanceHead,governanceIdentity,intentToken,signature'||x.intentToken!==v.token||x.governanceIdentity!==m.governanceIdentity||!Number.isSafeInteger(x.epoch)||x.epoch<0||x.epoch>=100||ancestry[x.epoch]!==x.governanceHead)throw Error('REVOCATION_CONTEXT');
 const payload=JSON.stringify(['PALACO-CITADEL-PERMIT-CANCELLATION-V46',m.governanceIdentity,x.epoch,x.governanceHead,v.token,...ctx.pins]);
 for(const [j,domain] of ['PRIMARY','SECONDARY','ATTESTOR'].entries())sig(ctx.keys[j],JSON.stringify(['PALACO-CITADEL-CANCEL-'+domain+'-V46',payload]),[x.signature,x.coSignature,x.attestorSignature][j]);
 }
 for(const p of [...m.usedPins,...m.witnessPins])used.add(p);
 heads.push(r.head);previous=r.head;last=r;
 }
 return {last,heads,used,digest:hash(text)};
}
function transition(ctx,prior,nextList,blocked){
 const next=roster(nextList),pins=[...next.keys()];
 if(exact(pins,[...prior.active.keys()])||pins.some(p=>blocked.has(p)||prior.used.has(p)&&!prior.active.has(p)))throw Error('ROSTER_REUSE');
 const epoch=prior.epoch+1;if(epoch>100)throw Error('ROSTER_LIMIT');
 const payload=JSON.stringify(['PALACO-CITADEL-FRESHNESS-SUCCESSION-V49',ctx.identity,epoch,prior.head,[...prior.active.keys()],pins]);
 return {next,epoch,payload,oldPayload:JSON.stringify(['PALACO-CITADEL-FRESHNESS-INCUMBENT-V49',payload]),newPayload:JSON.stringify(['PALACO-CITADEL-FRESHNESS-SUCCESSOR-V49',payload])};
}
function succession(ctx,text,blocked){
 const list=parse(text,2*1024*1024);
 if(!Array.isArray(list)||list.length>100||[...ctx.freshness.keys()].some(p=>blocked.has(p)))throw Error('ROSTER_CONTEXT');
 let prior={epoch:0,head:ctx.genesis,active:ctx.freshness,used:new Set(ctx.freshness.keys())};
 for(const r of list){
 if(!r||Object.keys(r).sort().join(',')!=='current,next,successor')throw Error('SUCCESSION_CONTEXT');
 const t=transition(ctx,prior,r.next,blocked);
 votes(prior.active,t.oldPayload,r.current);votes(t.next,t.newPayload,r.successor);
 prior={epoch:t.epoch,head:hash(JSON.stringify([t.payload,r.current,r.successor])),active:t.next,used:new Set([...prior.used,...t.next.keys()])};
 }
 return prior;
}
export function prepareFreshnessSuccession(configText,historyText,rosterText,next){
 try{gate();const ctx=context(configText),h=history(ctx,historyText),s=succession(ctx,rosterText,h.used),t=transition(ctx,s,next,h.used);
 return {state:'PREPARED_FRESHNESS_SUCCESSION_EVIDENCE_ONLY',identity:ctx.identity,epoch:t.epoch,previous:s.head,oldPayload:t.oldPayload,newPayload:t.newPayload,authorization:'DENY'};
 }catch{return deny();}
}
function request(ctx,h,s,expected){
 if(!expected||Object.keys(expected).sort().join(',')!=='minimumHead,minimumRevision,nonce,rosterEpoch,rosterHead'||!hex(expected.nonce)||!hex(expected.minimumHead)||!Number.isSafeInteger(expected.minimumRevision)||expected.minimumRevision<0||expected.minimumRevision>=h.heads.length||h.heads[expected.minimumRevision]!==expected.minimumHead||expected.rosterEpoch!==s.epoch||expected.rosterHead!==s.head)throw Error('EXTERNAL_FLOOR');
 const payload=JSON.stringify(['PALACO-CITADEL-EXTERNAL-CHECKPOINT-FRESHNESS-V49',ctx.identity,s.epoch,s.head,expected.nonce,expected.minimumRevision,expected.minimumHead,h.last.identity,h.last.revision,h.last.head,h.digest]);
 return {payload,identity:ctx.identity,revision:h.last.revision,head:h.last.head,historyDigest:h.digest,rosterEpoch:s.epoch,rosterHead:s.head,activePins:[...s.active.keys()],retiredPins:[...s.used].filter(p=>!s.active.has(p)),authorization:'DENY'};
}
export function inspectFreshnessRoster(configText,historyText,rosterText){
 try{gate();const ctx=context(configText),h=history(ctx,historyText),s=succession(ctx,rosterText,h.used);return {state:'VERIFIED_FRESHNESS_ROSTER_EVIDENCE_ONLY',identity:ctx.identity,epoch:s.epoch,head:s.head,activePins:[...s.active.keys()],retiredPins:[...s.used].filter(p=>!s.active.has(p)),authorization:'DENY'};}catch{return deny();}
}
export function prepareExternalFreshness(configText,historyText,rosterText,expected){
 try{gate();const ctx=context(configText),h=history(ctx,historyText),s=succession(ctx,rosterText,h.used);return {state:'PREPARED_EXTERNAL_FRESHNESS_EVIDENCE_ONLY',...request(ctx,h,s,expected)};}catch{return deny();}
}
export function verifyExternalFreshness(configText,historyText,rosterText,expected,receiptText){
 try{gate();const ctx=context(configText),h=history(ctx,historyText),s=succession(ctx,rosterText,h.used),r=request(ctx,h,s,expected),receipt=parse(receiptText,4096);
 if(!receipt||Object.keys(receipt).sort().join(',')!=='signatures')throw Error('RECEIPT_CONTEXT');
 votes(s.active,r.payload,receipt.signatures);
 return {state:'VERIFIED_EXTERNAL_FRESHNESS_EVIDENCE_ONLY',...r};
 }catch{return deny();}
}
