// v30 CI-only detached quarantine evidence; no authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const pos=x=>Number.isSafeInteger(x)&&x>0;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t,max=262144){if(typeof t!=='string'||Buffer.byteLength(t)>max)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(pem){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
const MAX_BUNDLE=9*1024*1024;
function context(configText){
 const c=parse(configText),t=parse(c.trustText),pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,c.reviewerPin,c.witnessPin,c.anchorPin,c.journalPin,c.custodyPin];
 if(![t.identity,...pins,c.initialFloorHead].every(hex)||new Set(pins).size!==11||!pos(c.initialFloorEpoch))throw Error('TRUST_CONFLICT');
 for(const [pem,p] of [[t.reviewerPem,t.reviewerPin],[t.witnessPem,t.witnessPin],[c.reviewerPem,c.reviewerPin],[c.witnessPem,c.witnessPin],[c.anchorPem,c.anchorPin],[c.journalPem,c.journalPin],[c.custodyPem,c.custodyPin]])if(pin(pem)!==p)throw Error('KEY_PIN');
 const key=createPublicKey(c.journalPem),custodyKey=createPublicKey(c.custodyPem);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-IDENTITY-V29',t.identity,...pins,c.initialFloorEpoch,c.initialFloorHead]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-GENESIS-V29',identity]));

 if(!hex(c.quarantineWitnessPin)||pins.includes(c.quarantineWitnessPin)||pin(c.quarantineWitnessPem)!==c.quarantineWitnessPin)throw Error('WITNESS_PIN_CONFLICT');
 const witness=createPublicKey(c.quarantineWitnessPem);
 function payload(a){return JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-TRANSITION-V29',identity,a.revision,a.previous,a.epoch,a.statusHead,a.sequence,a.snapshotHead,a.anchorDigest]);}
 function validate(a,prior){
 if(!a||Object.keys(a).sort().join(',')!=='anchorDigest,epoch,previous,revision,sequence,signature,snapshotHead,statusHead'||!pos(a.revision)||a.revision!==prior.revision+1||a.previous!==prior.head||!pos(a.epoch)||!pos(a.sequence)||![a.statusHead,a.snapshotHead,a.anchorDigest].every(hex)||a.epoch<prior.epoch||a.sequence<=prior.sequence||(a.epoch===prior.epoch&&a.statusHead!==prior.statusHead))throw Error('TRANSITION_CONFLICT');
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))throw Error('JOURNAL_SIGNATURE');
 const b=Buffer.from(a.signature,'base64url'),p=payload(a);
 if(b.length!==64||b.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},b))throw Error('JOURNAL_SIGNATURE');
 return {...a,head:hash(JSON.stringify([p,a.signature]))};
 }

 function verifyReceipt(receipt,prior,members){
 if(!receipt||Object.keys(receipt).sort().join(',')!=='first,head,revision,second,signature'||receipt.revision!==prior.revision||receipt.head!==prior.head)throw Error('INCIDENT_RECEIPT_CONTEXT');
 const a=receipt.first,b=receipt.second;
 if(!a||!b||!pos(a.revision)||a.revision!==b.revision||a.revision>prior.revision+1)throw Error('INCIDENT_REVISION');
 const predecessor=members.get(a.revision-1);
 if(!predecessor)throw Error('INCIDENT_PREDECESSOR');
 validate(a,predecessor);validate(b,predecessor);
 // A different signature or proof digest over the same terminal anchor is not equivocation.
 const tuple=x=>JSON.stringify([x.epoch,x.statusHead,x.sequence,x.snapshotHead]);
 if(tuple(a)===tuple(b))throw Error('NO_CONFLICT');
 const digests=[hash(payload(a)),hash(payload(b))].sort();
 const message=JSON.stringify(['PALACO-CITADEL-CONFLICT-CUSTODY-V29',identity,c.custodyPin,prior.revision,prior.head,a.revision,a.previous,...digests]);
 if(typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))throw Error('CUSTODY_SIGNATURE');
 const sig=Buffer.from(receipt.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==receipt.signature||!verify('sha256',Buffer.from(message),{key:custodyKey,dsaEncoding:'ieee-p1363'},sig))throw Error('CUSTODY_SIGNATURE');
 return hash(message);
 }

 function replay(bundleText,revision,head,expectedIncident){
 if(!Number.isSafeInteger(revision)||revision<0||revision>1000||!hex(head)||!hex(expectedIncident))throw Error('EXTERNAL_FLOOR');
 const b=parse(bundleText,MAX_BUNDLE);
 if(!b||Object.keys(b).sort().join(',')!=='identity,receipt,records,schema'||b.schema!=='palaco-citadel-portable-quarantine-v30'||b.identity!==identity||!Array.isArray(b.records)||b.records.length!==revision||typeof b.receipt!=='string')throw Error('BUNDLE_CONTEXT');
 let prior={revision:0,head:genesis,epoch:c.initialFloorEpoch,statusHead:c.initialFloorHead,sequence:0},bytes=0;const members=new Map([[0,prior]]);
 for(const record of b.records){
 if(typeof record!=='string'||(bytes+=Buffer.byteLength(record))>4*1024*1024)throw Error('LEDGER_LIMIT');
 prior=validate(parse(record),prior);members.set(prior.revision,prior);
 }
 if(prior.revision!==revision||prior.head!==head)throw Error('ANCHOR_CONFLICT');
 const incidentDigest=verifyReceipt(parse(b.receipt),prior,members);
 if(incidentDigest!==expectedIncident)throw Error('INCIDENT_FLOOR_CONFLICT');
 return {identity,revision,head,incidentDigest,bundleDigest:hash(bundleText)};
 }
 function witnessPayload(r){return JSON.stringify(['PALACO-CITADEL-PORTABLE-QUARANTINE-WITNESS-V30',identity,c.quarantineWitnessPin,r.revision,r.head,r.incidentDigest,r.bundleDigest]);}
 return {identity,replay,witnessPayload,witness};
}
export function exportQuarantineEvidence(path,configText,revision,head,incidentDigest){
 let db;
 try{
 gate();const c=context(configText);
 if(typeof path!=='string'||!path||path===':memory:'||!Number.isSafeInteger(revision)||revision<0||revision>1000||!hex(head)||!hex(incidentDigest))throw Error('INVALID_EXPECTATION');
 db=new DatabaseSync(path,{readOnly:true});db.exec('BEGIN');
 const ids=db.prepare('SELECT * FROM external_v29_identity LIMIT 2').all();
 if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==c.identity)throw Error('IDENTITY_CONFLICT');
 const records=[];let bytes=0;
 for(const r of db.prepare('SELECT revision,record,head FROM external_v29_anchors ORDER BY revision').iterate()){
 if(records.length>=1000||r.revision!==records.length+1||typeof r.record!=='string'||(bytes+=Buffer.byteLength(r.record))>4*1024*1024)throw Error('LEDGER_LIMIT');
 const a=parse(r.record),p=JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-TRANSITION-V29',c.identity,a.revision,a.previous,a.epoch,a.statusHead,a.sequence,a.snapshotHead,a.anchorDigest]);
 if(r.head!==hash(JSON.stringify([p,a.signature])))throw Error('PERSISTED_HEAD_CONFLICT');
 records.push(r.record);
 }
 const rows=db.prepare('SELECT * FROM external_v29_incident LIMIT 2').all();
 if(rows.length!==1||rows[0].singleton!==1||rows[0].digest!==incidentDigest)throw Error('INCIDENT_MISSING_OR_CONFLICT');
 const bundleText=JSON.stringify({schema:'palaco-citadel-portable-quarantine-v30',identity:c.identity,records,receipt:rows[0].receipt});
 const r=c.replay(bundleText,revision,head,incidentDigest);
 return {state:'EXPORTED_QUARANTINE_EVIDENCE_ONLY',...r,bundleText,witnessPayload:c.witnessPayload(r),authorization:'DENY'};
 }catch{return deny('EXPORT_FAILURE');}finally{if(db)db.close();}
}
export function verifyPortableQuarantine(bundleText,checkpointText,configText,revision,head,incidentDigest){
 try{
 gate();const c=context(configText),r=c.replay(bundleText,revision,head,incidentDigest),w=parse(checkpointText);
 if(!w||Object.keys(w).sort().join(',')!=='bundleDigest,signature'||w.bundleDigest!==r.bundleDigest||typeof w.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(w.signature))return deny('WITNESS_CHECKPOINT_CONFLICT');
 const s=Buffer.from(w.signature,'base64url');
 if(s.length!==64||s.toString('base64url')!==w.signature||!verify('sha256',Buffer.from(c.witnessPayload(r)),{key:c.witness,dsaEncoding:'ieee-p1363'},s))return deny('WITNESS_SIGNATURE');
 return {state:'VERIFIED_PORTABLE_QUARANTINE_EVIDENCE_ONLY',...r,authorization:'DENY'};
 }catch{return deny('PORTABLE_VERIFICATION_FAILURE');}
}
