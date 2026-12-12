// CI-only monotonic signed status ledger. Never authorizes issuance.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {verifyIncidentBundle} from './registry-pin-external-incident-anchor-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
export function inspectReadOnlyStatus(path,trustText,epoch,head){
 let db;
 try{
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const t=parse(trustText),pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin];
 if(![t.identity,...pins].every(hex)||new Set(pins).size!==6)throw Error('TRUST_CONFLICT');
 const reviewer=createPublicKey(t.reviewerPem),witness=createPublicKey(t.witnessPem);
 for(const [k,p] of [[reviewer,t.reviewerPin],[witness,t.witnessPin]])if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==p)throw Error('KEY_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-STATUS-IDENTITY-V20',t.identity,...pins]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-STATUS-GENESIS-V20',identity]));
 db=new DatabaseSync(path,{readOnly:true});
 db.exec('BEGIN');
 function same(){const rows=db.prepare('SELECT * FROM issuance_v20_identity LIMIT 2').all();return rows.length===1&&rows[0].singleton===1&&rows[0].identity===identity;}
 function validate(prior,statusText,bundleText){
 const s=parse(statusText);
 if(s.epoch!==prior.epoch+1||s.previous!==prior.head||!['CLEAR','QUARANTINED'].includes(s.status)||(s.status==='CLEAR'?s.incident!==null:!hex(s.incident)))throw Error('STATUS_TRANSITION');
 if(prior.status==='QUARANTINED'&&(s.status!=='QUARANTINED'||s.incident!==prior.incident))throw Error('IRREVERSIBLE_QUARANTINE');
 if(s.status==='CLEAR'){if(bundleText!==null)throw Error('UNEXPECTED_BUNDLE');}
 else if(verifyIncidentBundle(JSON.stringify({...t,expectedIncident:s.incident}),bundleText).state!=='VERIFIED_QUARANTINE_EVIDENCE')throw Error('INCIDENT_UNVERIFIED');
 const p=JSON.stringify(['PALACO-CITADEL-STATUS-TRANSITION-V20',identity,s.epoch,s.previous,s.status,s.incident,bundleText===null?null:hash(bundleText)]);
 if(typeof s.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s.signature))throw Error('STATUS_SIGNATURE');
 const b=Buffer.from(s.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==s.signature||!verify('sha256',Buffer.from(p),{key:reviewer,dsaEncoding:'ieee-p1363'},b))throw Error('STATUS_SIGNATURE');
 return {epoch:s.epoch,head:hash(p),status:s.status,incident:s.incident};
 }
 function scan(){
 if(!same())throw Error('IDENTITY_CONFLICT');
 let prior={epoch:0,head:genesis,status:'UNKNOWN',incident:null},bytes=0;
 for(const r of db.prepare('SELECT * FROM issuance_v20_status ORDER BY epoch').iterate()){
 if(prior.epoch>=1000||(bytes+=Buffer.byteLength(r.status_text)+(r.bundle_text===null?0:Buffer.byteLength(r.bundle_text)))>32*1024*1024)throw Error('LEDGER_LIMIT');
 const next=validate(prior,r.status_text,r.bundle_text);
 if(next.epoch!==r.epoch||next.head!==r.head)throw Error('LEDGER_CONFLICT');
 prior=next;
 }
 return {prior,bytes};
 }

 const {prior:r}=scan();
 if(r.epoch!==epoch||r.head!==head)return deny('ANCHOR_CONFLICT');
 return {state:r.status==='QUARANTINED'?'QUARANTINED':r.status==='CLEAR'?'VERIFIED_CLEAR_EVIDENCE_ONLY':'UNINITIALIZED',...r,identity,authorization:'DENY'};
 }catch{return deny('READ_ONLY_LEDGER_FAILURE');}finally{if(db)db.close();}
}
import {inspectIncidentEnforcement} from './registry-pin-incident-enforcement-ci.mjs';
export function inspectReadOnlyBoundary(incidentPath,statusPath,trustText,statusText,expectedEpoch,expectedHead){
 if(!Number.isSafeInteger(expectedEpoch)||expectedEpoch<1||!hex(expectedHead))return deny('INVALID_EXPECTATION');
 const first=inspectReadOnlyStatus(statusPath,trustText,expectedEpoch,expectedHead);
 if(first.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY')return deny('STATUS_'+first.state);
 const local=inspectIncidentEnforcement(incidentPath,trustText,statusText,null);
 if(local.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY'||local.epoch!==first.epoch)return deny('INCIDENT_STATUS_CONFLICT');
 const last=inspectReadOnlyStatus(statusPath,trustText,expectedEpoch,expectedHead);
 if(last.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY')return deny('STATUS_CHANGED');
 const digest=hash(JSON.stringify(['PALACO-CITADEL-READ-ONLY-REVIEW-V22',first.identity,first.epoch,first.head,local.statusDigest]));
 return {state:'VERIFIED_REVIEW_ONLY',digest,epoch:first.epoch,authorization:'DENY'};
}
