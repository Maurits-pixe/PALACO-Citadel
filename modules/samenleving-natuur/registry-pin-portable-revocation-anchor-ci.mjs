// v48 portable terminal v47 certificate; no database or operational authority.
import {createHash,createPublicKey,verify} from 'node:crypto';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export const MAX_ANCHOR_CERTIFICATE=3*1024*1024;
export const MAX_ANCHORED_PERMIT=4*1024*1024;
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('CERTIFICATE_LIMIT');return JSON.parse(s);}
export function readPortableRevocationAnchor(certificateText,anchors){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(!Array.isArray(anchors)||anchors.length!==2)throw Error('ANCHOR_ROSTER');
 const keys=new Map();let pin='';
 for(const a of anchors){
 if(!a||Object.keys(a).sort().join(',')!=='pem,pin'||!hex(a.pin)||a.pin<=pin)throw Error('ANCHOR_ROSTER');
 const k=createPublicKey(a.pem);
 if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==a.pin)throw Error('ANCHOR_PIN');
 keys.set(a.pin,k);pin=a.pin;
 }
 const c=parse(certificateText,MAX_ANCHOR_CERTIFICATE);
 if(!c||Object.keys(c).sort().join(',')!=='head,manifestText,previous,receiptText,revision'||!hex(c.previous)||!hex(c.head)||!Number.isSafeInteger(c.revision)||c.revision<1||c.revision>100)throw Error('CERTIFICATE_CONTEXT');
 const m=parse(c.manifestText,2*1024*1024),r=parse(c.receiptText,4096);
 if(!m||Object.keys(m).sort().join(',')!=='cancellationHead,cancellationRevision,custodyHead,custodyIdentity,custodyRevision,entries,epoch,governanceGenesis,governanceHead,governanceIdentity,intentHead,intentIdentity,intentSequence,revocationDigest,revocations,usedPins,witnessPins'||![m.cancellationHead,m.custodyHead,m.custodyIdentity,m.governanceGenesis,m.governanceHead,m.governanceIdentity,m.intentHead,m.intentIdentity,m.revocationDigest].every(hex)||![m.cancellationRevision,m.custodyRevision,m.epoch,m.intentSequence].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=100)||m.custodyRevision<1||!Array.isArray(m.entries)||m.entries.length!==m.epoch||!Array.isArray(m.revocations)||m.revocations.length!==m.cancellationRevision)throw Error('MANIFEST_CONTEXT');
 for(const list of [m.usedPins,m.witnessPins])if(!Array.isArray(list)||list.length>3000||!list.every((x,n)=>hex(x)&&(n===0||x>list[n-1]))||list.some(x=>keys.has(x)))throw Error('ANCHOR_ROLE_CONFLICT');
 let previous=m.governanceGenesis;
 for(const [n,e] of m.entries.entries()){
 if(!e||Object.keys(e).sort().join(',')!=='action,currentSigners,decisionDigest,epoch,head,permitDigest,previous,transitionDigest'||e.epoch!==n+1||e.previous!==previous||![e.head,e.permitDigest,e.decisionDigest,e.transitionDigest].every(hex)||!['ROTATE','REVOKE','ROSTER'].includes(e.action)||!Array.isArray(e.currentSigners)||e.currentSigners.length<9||e.currentSigners.length>12||!e.currentSigners.every((x,j)=>hex(x)&&m.usedPins.includes(x)&&(j===0||x>e.currentSigners[j-1])))throw Error('HISTORY_CONTEXT');
 previous=e.head;
 }
 if(previous!==m.governanceHead)throw Error('HISTORY_HEAD');
 let token='';
 for(const v of m.revocations){if(!v||Object.keys(v).sort().join(',')!=='receiptText,token'||!hex(v.token)||v.token<=token||typeof v.receiptText!=='string'||Buffer.byteLength(v.receiptText)>4096)throw Error('REVOCATION_CONTEXT');token=v.token;}
 if(hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-SET-V47',m.governanceIdentity,m.revocations]))!==m.revocationDigest)throw Error('REVOCATION_DIGEST');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-ANCHOR-IDENTITY-V47',m.intentIdentity,...keys.keys()]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-ANCHOR-GENESIS-V47',identity]));
 if(c.revision===1&&c.previous!==genesis)throw Error('CERTIFICATE_GENESIS');
 const digest=hash(c.manifestText);
 if(!r||Object.keys(r).sort().join(',')!=='anchors,manifestDigest'||r.manifestDigest!==digest||!Array.isArray(r.anchors)||r.anchors.length!==2)throw Error('RECEIPT_CONTEXT');
 const payload=JSON.stringify(['PALACO-CITADEL-REVOCATION-CHECKPOINT-V47',identity,c.revision,c.previous,digest,m.revocationDigest,m.cancellationHead]);
 for(const [n,p] of [...keys.keys()].entries()){
 const s=r.anchors[n];if(!s||Object.keys(s).sort().join(',')!=='pin,signature'||s.pin!==p||typeof s.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s.signature))throw Error('ANCHOR_SIGNATURE');
 const b=Buffer.from(s.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==s.signature||!verify('sha256',Buffer.from(payload),{key:keys.get(p),dsaEncoding:'ieee-p1363'},b))throw Error('ANCHOR_SIGNATURE');
 }
 if(hash(JSON.stringify([payload,r.anchors]))!==c.head)throw Error('CERTIFICATE_HEAD');
 return {identity,revision:c.revision,head:c.head,previous:c.previous,manifest:m,certificateDigest:hash(certificateText)};
}
export function verifyPortableRevocationAnchor(certificateText,anchors,revision,head){
 try{const r=readPortableRevocationAnchor(certificateText,anchors);if(r.revision!==revision||r.head!==head)throw Error('EXTERNAL_FLOOR');
 return {state:'VERIFIED_PORTABLE_REVOCATION_ANCHOR_EVIDENCE_ONLY',...r,authorization:'DENY'};
 }catch{return {state:'DENY',reason:'CERTIFICATE_VERIFICATION_FAILURE',authorization:'DENY'};}
}
