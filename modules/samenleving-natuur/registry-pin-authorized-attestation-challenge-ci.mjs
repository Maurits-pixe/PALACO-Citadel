// CI-only authenticated challenge authority adapter. No production authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {openChallengeRegistry} from './registry-pin-durable-attestation-challenge-ci.mjs';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>65536)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(key){if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(key.export({type:'spki',format:'der'}));}
export function openAuthorizedChallengeRegistry(path,configText,attestorPem,authorityPem,authorityPin){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 const c=parse(configText),authority=createPublicKey(authorityPem),attestorPin=pin(createPublicKey(attestorPem));
 if(![c.journalId,c.issuerPin,c.expectedGenesis,authorityPin].every(hex)||pin(createPublicKey(c.issuerPem))!==c.issuerPin||pin(authority)!==authorityPin||new Set([authorityPin,attestorPin,c.issuerPin]).size!==3)throw Error('AUTHORITY_PIN_CONFLICT');
 const registry=openChallengeRegistry(path,configText,attestorPem);
 function authenticate(expectationText,contractText,checkTime){
 const e=parse(expectationText),a=parse(contractText);
 if(!hex(e.challenge)||e.attestorPin!==attestorPin||!Number.isSafeInteger(a.notBefore)||!Number.isSafeInteger(a.expiresAt)||a.notBefore<0||a.expiresAt<=a.notBefore||a.expiresAt-a.notBefore>300000)return 'INVALID_CONTRACT';
 const payload=['PALACO-CITADEL-CHALLENGE-AUTHORITY-V13',authorityPin,hash(configText),hash(expectationText),a.notBefore,a.expiresAt];
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))return 'INVALID_SIGNATURE';
 const b=Buffer.from(a.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(JSON.stringify(payload)),{key:authority,dsaEncoding:'ieee-p1363'},b))return 'INVALID_SIGNATURE';
 const now=Date.now();
 if(checkTime&&(now<a.notBefore||now>=a.expiresAt))return 'CHALLENGE_OUTSIDE_WINDOW';
 return null;
 }
 function issue(evidencePath,expectationText,contractText,privatePem){
 try{const reason=authenticate(expectationText,contractText,true);return reason?deny(reason):registry.issue(evidencePath,expectationText,privatePem);}catch{return deny('AUTHORITY_FAILURE');}
 }
 function recover(expectationText,contractText){
 try{const reason=authenticate(expectationText,contractText,false);return reason?deny(reason):registry.recover(expectationText);}catch{return deny('AUTHORITY_FAILURE');}
 }
 return Object.freeze({issue,recover,close:registry.close});
}
