// CI-only signed readback attestation; separate key, no production trust.
import {createHash,createPublicKey,createPrivateKey,sign,verify} from 'node:crypto';
import {inspectEvidenceHistory} from './registry-pin-evidence-root-cas-ci.mjs';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>65536)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(key){if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');}
function context(configText,expectationText){
 const c=parse(configText),e=parse(expectationText);
 if(![c.journalId,c.issuerPin,c.expectedGenesis,e.pair,e.evidenceHead,e.attestorPin,e.challenge].every(hex)||e.attestorPin===c.issuerPin||!Number.isSafeInteger(e.revision)||e.revision<0||e.revision>1000)throw Error('INVALID_CONTEXT');
 if(pin(createPublicKey(c.issuerPem))!==c.issuerPin)throw Error('ISSUER_PIN');
 return {c,e,payload:['PALACO-CITADEL-COMMIT-ATTESTATION-V11',c.journalId,c.issuerPin,c.expectedGenesis,e.attestorPin,e.revision,e.pair,e.evidenceHead,e.challenge]};
}
export function attestCommit(path,configText,expectationText,privatePem){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 const {e,payload}=context(configText,expectationText);
 const key=createPrivateKey(privatePem);
 if(pin(createPublicKey(key))!==e.attestorPin)return deny('ATTESTOR_PIN');
 const r=inspectEvidenceHistory(path,configText,e.revision,e.pair);
 if(r.state!=='VERIFIED_EVIDENCE_ONLY'||r.evidenceHead!==e.evidenceHead)return deny('READBACK_CONFLICT');
 const signature=sign('sha256',Buffer.from(JSON.stringify(payload)),{key,dsaEncoding:'ieee-p1363'}).toString('base64url');
 return {state:'SIGNED_EVIDENCE_ONLY',payload,signature,authorization:'DENY'};
 }catch{return deny('ATTESTATION_FAILURE');}
}
export function verifyCommitAttestation(configText,expectationText,attestationText,publicPem){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 const {e,payload}=context(configText,expectationText),a=parse(attestationText);
 const key=createPublicKey(publicPem);
 if(pin(key)!==e.attestorPin)return deny('ATTESTOR_PIN');
 if(a.state!=='SIGNED_EVIDENCE_ONLY'||a.authorization!=='DENY'||JSON.stringify(a.payload)!==JSON.stringify(payload))return deny('ATTESTATION_CONTEXT');
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))return deny('INVALID_SIGNATURE');
 const bytes=Buffer.from(a.signature,'base64url');
 if(bytes.length!==64||bytes.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(JSON.stringify(payload)),{key,dsaEncoding:'ieee-p1363'},bytes))return deny('INVALID_SIGNATURE');
 return {state:'VERIFIED_EVIDENCE_ONLY',revision:e.revision,pair:e.pair,evidenceHead:e.evidenceHead,authorization:'DENY'};
 }catch{return deny('VERIFICATION_FAILURE');}
}
