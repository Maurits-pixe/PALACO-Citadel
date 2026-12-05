// CI-only fail-closed incident review. No operational authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {verifyIncidentBundle} from './registry-pin-external-incident-anchor-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
export function inspectIncidentEnforcement(path,trustText,statusText,bundleText){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 let db;
 try{
 const t=parse(trustText),s=parse(statusText);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin];
 if(![t.identity,t.expectedStatusDigest,...pins].every(hex)||new Set(pins).size!==6||!Number.isSafeInteger(t.expectedEpoch)||t.expectedEpoch<1)return deny('TRUST_CONFLICT');
 const k=createPublicKey(t.reviewerPem);
 if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==t.reviewerPin)return deny('REVIEWER_PIN');
 if(s.epoch!==t.expectedEpoch||!['CLEAR','QUARANTINED'].includes(s.status)||(s.status==='CLEAR'?s.incident!==null:!hex(s.incident)))return deny('STATUS_CONFLICT');
 const payload=['PALACO-CITADEL-INCIDENT-STATUS-V19',t.identity,...pins,s.epoch,s.status,s.incident];
 const p=JSON.stringify(payload);
 if(hash(p)!==t.expectedStatusDigest)return deny('STATUS_ANCHOR_CONFLICT');
 if(typeof s.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s.signature))return deny('STATUS_SIGNATURE');
 const b=Buffer.from(s.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==s.signature||!verify('sha256',Buffer.from(p),{key:k,dsaEncoding:'ieee-p1363'},b))return deny('STATUS_SIGNATURE');
 if(s.status==='QUARANTINED'){
 const evidence=verifyIncidentBundle(JSON.stringify({...t,expectedIncident:s.incident}),bundleText);
 if(evidence.state!=='VERIFIED_QUARANTINE_EVIDENCE')return deny('EXTERNAL_INCIDENT_UNVERIFIED');
 }
 db=new DatabaseSync(path,{readOnly:true});db.exec('BEGIN');
 const identities=db.prepare('SELECT * FROM issuance_v17_identity').all();
 const rows=db.prepare('SELECT * FROM issuance_v17_incidents LIMIT 2').all();
 if(identities.length!==1||identities[0].singleton!==1||identities[0].identity!==t.identity)return deny('LOCAL_IDENTITY_CONFLICT');
 if(s.status==='QUARANTINED'){
 const bundle=parse(bundleText);
 return {state:'DENY',reason:rows.length===1&&rows[0].singleton===1&&rows[0].digest===s.incident&&rows[0].evidence===bundle.evidence?'EXTERNAL_QUARANTINE':'LOCAL_QUARANTINE_CONFLICT',externalIncident:s.incident,authorization:'DENY'};
 }
 if(rows.length!==0)return deny('LOCAL_INCIDENT_PRESENT');
 if(bundleText!==null)return deny('UNEXPECTED_INCIDENT_BUNDLE');
 return {state:'VERIFIED_CLEAR_EVIDENCE_ONLY',epoch:s.epoch,statusDigest:t.expectedStatusDigest,authorization:'DENY'};
 }catch{return deny('INSPECTION_FAILURE');}finally{if(db)db.close();}
}
