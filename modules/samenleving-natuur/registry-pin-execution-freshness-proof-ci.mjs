// v51 CI-only portable, scope-bound freshness proof. Source commit consumes it locally.
import {createHash} from 'node:crypto';
import {verifyExternalFreshness,inspectFreshnessRoster} from './registry-pin-external-checkpoint-freshness-ci.mjs';
import {readPortableRevocationAnchor} from './registry-pin-portable-revocation-anchor-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export const MAX_FRESH_PERMIT=8*1024*1024;
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('PROOF_LIMIT');return JSON.parse(s);}
export function executionFreshnessScope(identity,epoch,previous,expectedHead,transitionDigest,receiptDigest,token,anchorCertificate){
 return hash(JSON.stringify(['PALACO-CITADEL-EXECUTION-FRESHNESS-SCOPE-V51',identity,epoch,previous,expectedHead,transitionDigest,receiptDigest,token,hash(anchorCertificate)]));
}
export function freshnessConfig(policy,identity,intentIdentity){
 return JSON.stringify({anchorKeys:policy.anchorKeys,freshnessKeys:policy.freshnessKeys,governanceIdentity:identity,intentIdentity,primaryWriter:{pem:policy.writerPem,pin:policy.writerPin},secondaryWriter:{pem:policy.coWriterPem,pin:policy.coWriterPin},attestor:{pem:policy.attestorPem,pin:policy.attestorPin}});
}
function readTerminalFreshness(proofText,policy,identity,anchorCertificate,scope,previousAnchor=null,previousFreshness=null,abandoned=false){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 const rotating=policy.rotateFreshness===true;
 const p=parse(proofText,4*1024*1024);
 if(!p||Object.keys(p).sort().join(',')!=='challengeText,head,historyText,initialFloorText,previous,receiptText,registryIdentity,rosterText,sequence'||![p.head,p.previous,p.registryIdentity].every(hex)||!Number.isSafeInteger(p.sequence)||p.sequence<1||p.sequence>100)throw Error('PROOF_CONTEXT');
 const a=readPortableRevocationAnchor(anchorCertificate,policy.anchorKeys);
 if(a.manifest.governanceIdentity!==identity)throw Error('GOVERNANCE_CONTEXT');
 const config=freshnessConfig(policy,identity,a.manifest.intentIdentity),root=parse(p.initialFloorText,4096);
 if(!root||Object.keys(root).sort().join(',')!=='minimumHead,minimumRevision,rosterEpoch,rosterHead'||!hex(root.minimumHead)||!hex(root.rosterHead)||!Number.isSafeInteger(root.minimumRevision)||root.minimumRevision<0||root.minimumRevision>a.revision||root.rosterEpoch!==0)throw Error('ROOT_CONTEXT');
 const registryIdentity=hash(JSON.stringify(['PALACO-CITADEL-DURABLE-FRESHNESS-IDENTITY-V50',hash(config),hash(p.initialFloorText)]));
 if(p.registryIdentity!==registryIdentity||p.sequence===1&&p.previous!==hash(JSON.stringify(['PALACO-CITADEL-DURABLE-FRESHNESS-GENESIS-V50',registryIdentity])))throw Error('REGISTRY_CONTEXT');
 const c=parse(p.challengeText,4096),e=c?.expected;
 if(!c||Object.keys(c).sort().join(',')!=='entropy,expected,scope'||!hex(c.entropy)||c.scope!==scope||!e||Object.keys(e).sort().join(',')!=='minimumHead,minimumRevision,nonce,rosterEpoch,rosterHead'||!hex(e.nonce)||!hex(e.minimumHead)||!Number.isSafeInteger(e.minimumRevision)||e.minimumRevision<root.minimumRevision||!Number.isSafeInteger(e.rosterEpoch)||e.rosterEpoch<0||e.rosterEpoch>100||!hex(e.rosterHead)||!rotating&&(e.rosterEpoch!==0||e.rosterHead!==root.rosterHead))throw Error('CHALLENGE_CONTEXT');
 if(e.nonce!==hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-NONCE-V50',registryIdentity,p.sequence,p.previous,scope,c.entropy,e.minimumRevision,e.minimumHead,e.rosterEpoch,e.rosterHead])))throw Error('NONCE_CONTEXT');
 // Source policy deliberately pins the original pair; rotated freshness rosters require a future source migration.
 if(!rotating&&p.rosterText!=='[]')throw Error('SOURCE_ROSTER_FIXED');
 const receipt=parse(p.receiptText,4096);
 let expected=e,signatureText=p.receiptText,reason=null;
 if(abandoned){
 if(!receipt||Object.keys(receipt).sort().join(',')!=='abandonmentReceipt,reason'||!['SUPERSEDED','INTENT_CANCELLED','OPERATOR_ABORT'].includes(receipt.reason))throw Error('ABANDONMENT_CONTEXT');
 reason=receipt.reason;
 const challengeToken=hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-CHALLENGE-V50',registryIdentity,p.sequence,p.previous,hash(p.challengeText)]));
 expected={...e,nonce:hash(JSON.stringify(['PALACO-CITADEL-ABANDON-FRESHNESS-V53',registryIdentity,p.sequence,p.previous,challengeToken,scope,e.nonce,reason]))};
 signatureText=receipt.abandonmentReceipt;
 }else if(receipt&&Object.hasOwn(receipt,'abandonmentReceipt'))throw Error('ABANDONED_PROOF');
 const v=verifyExternalFreshness(config,p.historyText,p.rosterText,expected,signatureText);
 if(v.state!=='VERIFIED_EXTERNAL_FRESHNESS_EVIDENCE_ONLY'||v.revision!==a.revision||v.head!==a.head||!rotating&&v.rosterHead!==root.rosterHead)throw Error('FRESHNESS_CONTEXT');
 const rosterList=parse(p.rosterText,2*1024*1024);
 const initial=inspectFreshnessRoster(config,p.historyText,'[]');
 if(initial.state!=='VERIFIED_FRESHNESS_ROSTER_EVIDENCE_ONLY'||initial.head!==root.rosterHead)throw Error('ROSTER_GENESIS');
 if(previousFreshness){
 const prefix=inspectFreshnessRoster(config,p.historyText,JSON.stringify(rosterList.slice(0,previousFreshness.rosterEpoch)));
 if(v.rosterEpoch<previousFreshness.rosterEpoch||prefix.state!=='VERIFIED_FRESHNESS_ROSTER_EVIDENCE_ONLY'||prefix.epoch!==previousFreshness.rosterEpoch||prefix.head!==previousFreshness.rosterHead)throw Error('SOURCE_ROSTER_ROLLBACK_OR_FORK');
 }
 const h=parse(p.historyText,4*1024*1024);
 if(h.certificates.at(-1)!==anchorCertificate)throw Error('TERMINAL_CERTIFICATE');
 const at=n=>n===0?parse(h.certificates[0],3*1024*1024).previous:parse(h.certificates[n-1],3*1024*1024).head;
 if(at(root.minimumRevision)!==root.minimumHead||previousAnchor&&at(previousAnchor.revision)!==previousAnchor.head)throw Error('ANCHOR_FORK');
 const token=hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-CHALLENGE-V50',registryIdentity,p.sequence,p.previous,hash(p.challengeText)]));
 const next={minimumRevision:v.revision,minimumHead:v.head,rosterEpoch:v.rosterEpoch,rosterHead:v.rosterHead};
 if(p.head!==hash(JSON.stringify([abandoned?'PALACO-CITADEL-ABANDONED-FRESHNESS-V53':'PALACO-CITADEL-CONSUMED-FRESHNESS-V50',registryIdentity,token,hash(p.historyText),hash(p.rosterText),hash(p.receiptText),next])))throw Error('CONSUMPTION_DIGEST');
 return {nonce:e.nonce,scope,reason,proofDigest:hash(proofText),anchor:a,token,registryIdentity,head:p.head,rosterEpoch:v.rosterEpoch,rosterHead:v.rosterHead,activePins:v.activePins,retiredPins:v.retiredPins};
}

export function readExecutionFreshness(proofText,policy,identity,anchorCertificate,scope,previousAnchor=null,previousFreshness=null){return readTerminalFreshness(proofText,policy,identity,anchorCertificate,scope,previousAnchor,previousFreshness,false);}
export function readAbandonedFreshness(proofText,policy,identity,anchorCertificate,scope,previousAnchor=null,previousFreshness=null){return readTerminalFreshness(proofText,policy,identity,anchorCertificate,scope,previousAnchor,previousFreshness,true);}
