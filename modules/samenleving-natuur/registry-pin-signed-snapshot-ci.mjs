// CI-only detached signed snapshot manifest; never authorizes execution.
import {createHash,createPublicKey,createPrivateKey,sign,verify} from 'node:crypto';
import {openSnapshotObservation} from './registry-pin-snapshot-observation-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(k){if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function context(trustText,statusText,expectationText,reviewerPem){
 const t=parse(trustText);parse(statusText);const e=parse(expectationText),key=createPublicKey(reviewerPem);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,e.snapshotReviewerPin];
 if(![t.identity,...pins,e.head,e.challenge,e.expectedManifestDigest].every(hex)||new Set(pins).size!==7||pin(key)!==e.snapshotReviewerPin||!Number.isSafeInteger(e.epoch)||e.epoch<1)throw Error('TRUST_CONFLICT');
 return {e,key,pins,identity:t.identity,trustDigest:hash(trustText),statusDigest:hash(statusText)};
}
function manifest(c,m){
 if(!m||typeof m!=='object'||Array.isArray(m)||Object.keys(m).length!==6||m.schema!=='palaco-citadel-observed-snapshot-v23'||m.epoch!==c.e.epoch||m.head!==c.e.head||!hex(m.reviewDigest)||m.trustDigest!==c.trustDigest||m.statusDigest!==c.statusDigest)throw Error('MANIFEST_CONFLICT');
 const canonical={schema:m.schema,epoch:m.epoch,head:m.head,reviewDigest:m.reviewDigest,trustDigest:m.trustDigest,statusDigest:m.statusDigest};
 if(hash(JSON.stringify(canonical))!==c.e.expectedManifestDigest)throw Error('MANIFEST_ANCHOR_CONFLICT');
 return canonical;
}
function payload(c,m){return ['PALACO-CITADEL-SIGNED-SNAPSHOT-V24',c.identity,...c.pins,c.e.challenge,c.e.expectedManifestDigest,m.schema,m.epoch,m.head,m.reviewDigest,m.trustDigest,m.statusDigest];}
export function signSnapshot(incidentPath,statusPath,trustText,statusText,expectationText,reviewerPem,privatePem){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 let observer;
 try{
 const c=context(trustText,statusText,expectationText,reviewerPem),privateKey=createPrivateKey(privatePem);
 if(pin(createPublicKey(privateKey))!==c.e.snapshotReviewerPin)return deny('SIGNER_PIN_CONFLICT');
 observer=openSnapshotObservation(incidentPath,statusPath);
 const r=observer.inspect(trustText,statusText,c.e.epoch,c.e.head);
 if(r.state!=='VERIFIED_OBSERVATION_ONLY')return deny('OBSERVATION_UNVERIFIED');
 const m=manifest(c,r.manifest),p=payload(c,m);
 const signature=sign('sha256',Buffer.from(JSON.stringify(p)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const bundle={manifest:m,signature};
 if(verifySignedSnapshot(trustText,statusText,expectationText,reviewerPem,JSON.stringify(bundle)).state!=='VERIFIED_SIGNED_EVIDENCE_ONLY')return deny('SELF_VERIFICATION');
 return {state:'SIGNED_EVIDENCE_ONLY',bundle,authorization:'DENY'};
 }catch{return deny('SIGNING_FAILURE');}finally{if(observer)observer.close();}
}
export function verifySignedSnapshot(trustText,statusText,expectationText,reviewerPem,bundleText){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 const c=context(trustText,statusText,expectationText,reviewerPem),b=parse(bundleText),m=manifest(c,b.manifest),p=payload(c,m);
 if(typeof b.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(b.signature))return deny('INVALID_SIGNATURE');
 const s=Buffer.from(b.signature,'base64url');
 if(s.length!==64||s.toString('base64url')!==b.signature||!verify('sha256',Buffer.from(JSON.stringify(p)),{key:c.key,dsaEncoding:'ieee-p1363'},s))return deny('INVALID_SIGNATURE');
 return {state:'VERIFIED_SIGNED_EVIDENCE_ONLY',manifestDigest:c.e.expectedManifestDigest,challenge:c.e.challenge,authorization:'DENY'};
 }catch{return deny('VERIFICATION_FAILURE');}
}
