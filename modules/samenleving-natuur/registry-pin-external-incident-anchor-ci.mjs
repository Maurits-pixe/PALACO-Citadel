// CI-only detached incident evidence verification and read-only reconciliation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function key(pem,pin){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==pin)throw Error('PIN');return k;}
function signed(k,p,s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))return false;const b=Buffer.from(s,'base64url');return b.length===64&&b.toString('base64url')===s&&verify('sha256',Buffer.from(JSON.stringify(p)),{key:k,dsaEncoding:'ieee-p1363'},b);}
export function verifyIncidentBundle(trustText,bundleText){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 const t=parse(trustText),b=parse(bundleText);
 const {identity,witnessPin,reviewerPin,issuerPin,authorityPin,attestorPin,sealPin,expectedIncident}=t;
 const pins=[witnessPin,reviewerPin,issuerPin,authorityPin,attestorPin,sealPin];
 if(![identity,expectedIncident,...pins].every(hex)||new Set(pins).size!==6)return deny('TRUST_CONFLICT');
 const witness=key(t.witnessPem,witnessPin),reviewer=key(t.reviewerPem,reviewerPin);
 if(typeof b.evidence!=='string'||Buffer.byteLength(b.evidence)>131072)return deny('EVIDENCE_BOUNDARY');
 const claims=JSON.parse(b.evidence);
 if(!Array.isArray(claims)||claims.length!==2)return deny('CLAIM_SHAPE');
 function valid(c){const p=c?.payload;return Array.isArray(p)&&p.length===8&&p[0]==='PALACO-CITADEL-TEMPORAL-WITNESS-V17'&&p[1]===identity&&p[2]===witnessPin&&Number.isSafeInteger(p[3])&&p[3]>0&&hex(p[4])&&Number.isSafeInteger(p[5])&&p[5]>=0&&Number.isSafeInteger(p[6])&&p[6]>=p[5]&&p[6]-p[5]<=300000&&hex(p[7])&&signed(witness,p,c.signature);}
 const [a,z]=claims;
 if(!valid(a)||!valid(z)||a.payload[3]!==z.payload[3]||JSON.stringify(a.payload)===JSON.stringify(z.payload))return deny('NO_AUTHENTICATED_CONFLICT');
 const digest=hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,b.evidence]));
 if(digest!==expectedIncident||b.digest!==digest)return deny('INCIDENT_ANCHOR_CONFLICT');
 const payload=['PALACO-CITADEL-QUARANTINE-ANCHOR-V18',identity,witnessPin,reviewerPin,digest,'QUARANTINED'];
 if(!signed(reviewer,payload,b.signature))return deny('REVIEWER_SIGNATURE');
 return {state:'VERIFIED_QUARANTINE_EVIDENCE',identity,digest,sequence:a.payload[3],authorization:'DENY'};
 }catch{return deny('BUNDLE_FAILURE');}
}
export function reconcileIncident(path,trustText,bundleText){
 const verified=verifyIncidentBundle(trustText,bundleText);
 if(verified.state!=='VERIFIED_QUARANTINE_EVIDENCE')return verified;
 let db;
 try{
 db=new DatabaseSync(path,{readOnly:true});db.exec('BEGIN');
 const identity=db.prepare('SELECT identity FROM issuance_v17_identity WHERE singleton=1').get();
 const row=db.prepare('SELECT evidence,digest FROM issuance_v17_incidents WHERE singleton=1').get();
 const b=parse(bundleText);
 if(identity?.identity!==verified.identity||!row||row.digest!==verified.digest||row.evidence!==b.evidence)return {...deny('LOCAL_QUARANTINE_CONFLICT'),externalIncident:verified.digest};
 return {...verified,localMatch:true};
 }catch{return {...deny('LOCAL_QUARANTINE_UNAVAILABLE'),externalIncident:verified.digest};}finally{if(db)db.close();}
}
