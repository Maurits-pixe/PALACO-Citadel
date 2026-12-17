// v54 independent recovery custody receipt: CI evidence only.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {statSync} from 'node:fs';
import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=()=>({state:'DENY',reason:'RECOVERY_CUSTODY_FAILURE',authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function fileId(path){const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
function context(configText){
 const c=parse(configText,262144),p=c.writerPolicy;
 if(!p||p.abandonmentFence!==true||!hex(p.attestorPin))throw Error('POLICY');
 const key=createPublicKey(p.attestorPem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(key.export({type:'spki',format:'der'}))!==p.attestorPin)throw Error('ATTESTOR_PIN');
 return {key,pin:p.attestorPin,configDigest:hash(configText)};
}
function describe(ctx,m){
 if(!m||Object.keys(m).sort().join(',')!=='digest,entries,epoch,head,identity'||![m.digest,m.head,m.identity].every(hex)||!Number.isSafeInteger(m.epoch)||m.epoch<0||m.epoch>100||!Array.isArray(m.entries)||m.entries.length>100)throw Error('MANIFEST');
 let previous='';
 for(const e of m.entries){
 if(!e||Object.keys(e).sort().join(',')!=='certificateDigest,epoch,nonce,proofDigest,reason,scope'||![e.certificateDigest,e.nonce,e.proofDigest,e.scope].every(hex)||e.nonce<=previous||!Number.isSafeInteger(e.epoch)||e.epoch<0||e.epoch>m.epoch||!['SUPERSEDED','INTENT_CANCELLED','OPERATOR_ABORT'].includes(e.reason))throw Error('ENTRY');
 previous=e.nonce;
 }
 if(hash(JSON.stringify(['PALACO-CITADEL-SOURCE-ABANDONMENTS-V54',m.identity,m.entries]))!==m.digest)throw Error('FENCE_DIGEST');
 const manifestText=JSON.stringify(m),manifestDigest=hash(manifestText),payload=JSON.stringify(['PALACO-CITADEL-INDEPENDENT-ABANDONMENT-CUSTODY-V54',ctx.configDigest,ctx.pin,m.identity,m.epoch,m.head,m.digest,manifestDigest]);
 return {manifestText,manifestDigest,payload,identity:m.identity,epoch:m.epoch,head:m.head,digest:m.digest,authorization:'DENY'};
}
export function prepareAbandonmentCustody(configText,leftPath,rightPath,epoch,head){
 try{gate();const ctx=context(configText),ids=[fileId(leftPath),fileId(rightPath)];if(ids[0]===ids[1])throw Error('ALIAS');
 function source(path){const j=openThresholdRecoveryGovernance(path,configText,false,true);try{const x=j.exportAbandonmentFence(epoch,head);if(x.state!=='VERIFIED_SOURCE_ABANDONMENT_FENCE_EVIDENCE_ONLY')throw Error('SOURCE_UNVERIFIED');return {identity:x.identity,epoch:x.epoch,head:x.head,entries:x.entries,digest:x.digest};}finally{j.close();}}
 const l=source(leftPath),r=source(rightPath);
 if(JSON.stringify(l)!==JSON.stringify(r)||fileId(leftPath)!==ids[0]||fileId(rightPath)!==ids[1])throw Error('SOURCE_DIVERGENCE');
 return {state:'PREPARED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY',...describe(ctx,l)};
 }catch{return deny();}
}
export function verifyAbandonmentCustody(configText,manifestText,receiptText,expected){
 try{gate();const ctx=context(configText),m=parse(manifestText,262144),d=describe(ctx,m),r=parse(receiptText,4096);
 if(!expected||Object.keys(expected).sort().join(',')!=='digest,epoch,head,identity'||expected.identity!==m.identity||expected.epoch!==m.epoch||expected.head!==m.head||expected.digest!==m.digest||d.manifestText!==manifestText||!r||Object.keys(r).sort().join(',')!=='manifestDigest,signature'||r.manifestDigest!==d.manifestDigest||typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('RECEIPT');
 const b=Buffer.from(r.signature,'base64url');if(b.length!==64||b.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(d.payload),{key:ctx.key,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');
 return {state:'VERIFIED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY',...d,receiptDigest:hash(receiptText)};
 }catch{return deny();}
}
export function reconcileAbandonmentCustody(configText,leftPath,rightPath,manifestText,receiptText,expected){
 const v=verifyAbandonmentCustody(configText,manifestText,receiptText,expected);if(v.state!=='VERIFIED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY')return deny();
 const live=prepareAbandonmentCustody(configText,leftPath,rightPath,expected.epoch,expected.head);
 if(live.state!=='PREPARED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY'||live.manifestText!==manifestText)return deny();
 return {...v,state:'RECONCILED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY'};
}
