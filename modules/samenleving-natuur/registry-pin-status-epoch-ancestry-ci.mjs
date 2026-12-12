// v27 CI-only status ancestry; replay of v20 and v26 protocols. Never authorizes execution.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {verifySignedSnapshot} from './registry-pin-signed-snapshot-ci.mjs';
import {verifyIncidentBundle} from './registry-pin-external-incident-anchor-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(k){if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function replayStatus(path,trustText,epoch,head){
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
 let prior={epoch:0,head:genesis,status:'UNKNOWN',incident:null},bytes=0;const members=new Map();
 for(const r of db.prepare('SELECT * FROM issuance_v20_status ORDER BY epoch').iterate()){
 if(prior.epoch>=1000||(bytes+=Buffer.byteLength(r.status_text)+(r.bundle_text===null?0:Buffer.byteLength(r.bundle_text)))>32*1024*1024)throw Error('LEDGER_LIMIT');
 const next=validate(prior,r.status_text,r.bundle_text);
 if(next.epoch!==r.epoch||next.head!==r.head)throw Error('LEDGER_CONFLICT');
 prior=next;members.set(next.epoch,next);
 }
 return {prior,bytes,members};
 }

 const {prior:r,members}=scan();
 if(r.epoch!==epoch||r.head!==head)return deny('ANCHOR_CONFLICT');
 return {state:r.status==='QUARANTINED'?'QUARANTINED':r.status==='CLEAR'?'VERIFIED_CLEAR_EVIDENCE_ONLY':'UNINITIALIZED',...r,identity,members,authorization:'DENY'};
 }catch{return deny('READ_ONLY_LEDGER_FAILURE');}finally{if(db)db.close();}
}

export function inspectStatusEpochAncestry(path,statusPath,trustText,reviewerPem,reviewerPin,witnessPem,witnessPin,checkpointText,expectedSequence,expectedHead,anchorText,anchorPem,anchorPin,floorEpoch,floorHead,requiredPredecessorText=null){
 let db;
 try{
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const t=parse(trustText),key=createPublicKey(reviewerPem);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,reviewerPin];
 if(![t.identity,...pins].every(hex)||new Set(pins).size!==7||pin(key)!==reviewerPin)throw Error('TRUST_CONFLICT');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-SNAPSHOT-SUCCESSION-IDENTITY-V25',t.identity,...pins]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-SNAPSHOT-SUCCESSION-GENESIS-V25',identity]));
 db=new DatabaseSync(path,{readOnly:true});
 const witness=createPublicKey(witnessPem);
 if(!hex(witnessPin)||pins.includes(witnessPin)||pin(witness)!==witnessPin)return deny('WITNESS_PIN_CONFLICT');
 const anchor=createPublicKey(anchorPem);
 if(!hex(anchorPin)||[...pins,witnessPin].includes(anchorPin)||pin(anchor)!==anchorPin)return deny('ANCHOR_PIN_CONFLICT');
 if(!Number.isSafeInteger(floorEpoch)||floorEpoch<1||!hex(floorHead))return deny('INVALID_EXTERNAL_FLOOR');
 const c0=parse(checkpointText);
 if(!Number.isSafeInteger(c0.epoch)||c0.epoch<floorEpoch||!hex(c0.statusHead))return deny('FLOOR_CONFLICT');
 const history=replayStatus(statusPath,trustText,c0.epoch,c0.statusHead);
 if(history.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY'||history.members.get(floorEpoch)?.head!==floorHead)return deny('STATUS_ANCESTRY_CONFLICT');
 const required=requiredPredecessorText===null?null:parse(requiredPredecessorText);
 if(required!==null&&(!required||Object.keys(required).sort().join(',')!=='head,sequence'||!Number.isSafeInteger(required.sequence)||required.sequence<1||!hex(required.head)))return deny('INVALID_REQUIRED_PREDECESSOR');
 db.exec('BEGIN');
 function trustMatches(text){const c=parse(text);return c.identity===t.identity&&['issuerPin','authorityPin','attestorPin','sealPin','witnessPin','reviewerPin'].every(k=>c[k]===t[k]);}
 function payload(r){return ['PALACO-CITADEL-SNAPSHOT-SUCCESSION-V25',identity,r.sequence,r.previous,r.challenge,hash(r.trust),hash(r.status),hash(r.expectation),hash(r.bundle)];}
 function validate(r,prior){
 const e=parse(r.expectation);
 const member=history.members.get(e.epoch);
 if(!member||member.head!==e.head||member.status!=='CLEAR')throw Error('STATUS_MEMBERSHIP');
 if(r.sequence!==prior.sequence+1||r.previous!==prior.head||e.epoch<prior.epoch||(e.epoch===prior.epoch&&prior.epoch>0&&e.head!==prior.statusHead)||e.challenge!==r.challenge||!hex(r.challenge)||e.snapshotReviewerPin!==reviewerPin||!trustMatches(r.trust))throw Error('SUCCESSION_CONFLICT');
 if(verifySignedSnapshot(r.trust,r.status,r.expectation,reviewerPem,r.bundle).state!=='VERIFIED_SIGNED_EVIDENCE_ONLY')throw Error('BUNDLE_CONFLICT');
 const p=JSON.stringify(payload(r));
 if(typeof r.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(r.signature))throw Error('SIGNATURE');
 const b=Buffer.from(r.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==r.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},b)||r.head!==hash(JSON.stringify([p,r.signature])))throw Error('SIGNATURE');
 return {sequence:r.sequence,head:r.head,epoch:e.epoch,statusHead:e.head};
 }
 function size(r){return ['trust','status','expectation','bundle'].reduce((n,k)=>n+Buffer.byteLength(r[k]),0);}
 function scan(){
 if(db.prepare('SELECT identity FROM issuance_v25_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,epoch:0,statusHead:null},bytes=0;const seen=new Set();
 for(const r of db.prepare('SELECT * FROM issuance_v25_snapshots ORDER BY sequence').iterate()){
 if(prior.sequence>=1000||(bytes+=size(r))>32*1024*1024||seen.has(r.challenge))throw Error('LEDGER_LIMIT_OR_REPLAY');
 prior=validate(r,prior);seen.add(r.challenge);
 if(required&&prior.sequence===required.sequence&&prior.head!==required.head)throw Error('REQUIRED_PREDECESSOR_CONFLICT');
 }return {prior,bytes,seen};
 }

 const {prior}=scan();
 if(required&&required.sequence>prior.sequence)return deny('REQUIRED_PREDECESSOR_MISSING');
 if(!Number.isSafeInteger(expectedSequence)||expectedSequence<1||prior.sequence!==expectedSequence||prior.head!==expectedHead)return deny('ANCHOR_CONFLICT');
 const c=parse(checkpointText);
 if(c.sequence!==prior.sequence||c.head!==prior.head||c.epoch!==prior.epoch||c.statusHead!==prior.statusHead)return deny('CHECKPOINT_CONFLICT');
 const p=JSON.stringify(['PALACO-CITADEL-SUCCESSION-WITNESS-V26',identity,witnessPin,c.sequence,c.head,c.epoch,c.statusHead]);
 if(typeof c.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(c.signature))return deny('WITNESS_SIGNATURE');
 const b=Buffer.from(c.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==c.signature||!verify('sha256',Buffer.from(p),{key:witness,dsaEncoding:'ieee-p1363'},b))return deny('WITNESS_SIGNATURE');
 const a=parse(anchorText);
 if(!a||typeof a!=='object'||Array.isArray(a)||Object.keys(a).sort().join(',')!=='epoch,floorEpoch,floorHead,head,sequence,signature,statusHead'||a.floorEpoch!==floorEpoch||a.floorHead!==floorHead||a.epoch!==prior.epoch||a.statusHead!==prior.statusHead||a.sequence!==prior.sequence||a.head!==prior.head)return deny('EXTERNAL_ANCHOR_CONFLICT');
 const ap=JSON.stringify(['PALACO-CITADEL-STATUS-ANCESTRY-WITNESS-V27',identity,history.identity,witnessPin,anchorPin,floorEpoch,floorHead,prior.epoch,prior.statusHead,prior.sequence,prior.head,hash(p)]);
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))return deny('EXTERNAL_ANCHOR_SIGNATURE');
 const ab=Buffer.from(a.signature,'base64url');
 if(ab.length!==64||ab.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(ap),{key:anchor,dsaEncoding:'ieee-p1363'},ab))return deny('EXTERNAL_ANCHOR_SIGNATURE');
 return {state:'VERIFIED_STATUS_ANCESTRY_EVIDENCE_ONLY',...prior,identity,floorEpoch,floorHead,anchorDigest:hash(ap),authorization:'DENY'};
 }catch{return deny('WITNESSED_LEDGER_FAILURE');}finally{if(db)db.close();}
}
