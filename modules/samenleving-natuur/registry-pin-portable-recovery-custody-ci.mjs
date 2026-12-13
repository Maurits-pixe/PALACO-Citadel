// v55 CI-only recovery custody ledger. All outcomes evidence only.
import {createHash,createPublicKey,verify} from 'node:crypto';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const bounded=n=>Number.isSafeInteger(n)&&n>=0&&n<=100;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
export function context(configText){
 const c=parse(configText,262144),p=c.writerPolicy;
 if(!p||p.abandonmentFence!==true||!hex(p.attestorPin))throw Error('POLICY');
 const key=createPublicKey(p.attestorPem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==p.attestorPin)throw Error('ATTESTOR_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-CUSTODY-IDENTITY-V55',hash(configText),p.attestorPin]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-CUSTODY-GENESIS-V55',identity]));
 return {key,pin:p.attestorPin,identity,genesis};
}
export function describe(ctx,prior,m){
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
export function authenticate(ctx,i,receiptText){
 const r=parse(receiptText,4096);
 if(!r||Object.keys(r).sort().join(',')!=='manifestDigest,signature'||r.manifestDigest!==i.manifestDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RECEIPT');
 const b=Buffer.from(r.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(i.payload),{key:ctx.key,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');
 return hash(JSON.stringify([i.payload,r.signature]));
}
const root=ctx=>({revision:0,head:ctx.genesis,manifest:null});
export function replay(ctx,rows){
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
