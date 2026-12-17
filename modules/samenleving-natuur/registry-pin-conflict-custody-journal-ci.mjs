// v29 CI-only conflict custody: one transaction for incident persistence and anchor fencing.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {inspectStatusEpochAncestry} from './registry-pin-status-epoch-ancestry-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const pos=x=>Number.isSafeInteger(x)&&x>0;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(pem){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function sameFile(a,b){const x=statSync(a),y=statSync(b);return x.dev===y.dev&&x.ino===y.ino;}
export function openQuarantinedAnchorJournal(path,configText,initialize=false){
 gate();
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),t=parse(c.trustText),pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,c.reviewerPin,c.witnessPin,c.anchorPin,c.journalPin,c.custodyPin];
 if(![t.identity,...pins,c.initialFloorHead].every(hex)||new Set(pins).size!==11||!pos(c.initialFloorEpoch))throw Error('TRUST_CONFLICT');
 for(const [pem,p] of [[t.reviewerPem,t.reviewerPin],[t.witnessPem,t.witnessPin],[c.reviewerPem,c.reviewerPin],[c.witnessPem,c.witnessPin],[c.anchorPem,c.anchorPin],[c.journalPem,c.journalPin],[c.custodyPem,c.custodyPin]])if(pin(pem)!==p)throw Error('KEY_PIN');
 const key=createPublicKey(c.journalPem),custodyKey=createPublicKey(c.custodyPem);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-IDENTITY-V29',t.identity,...pins,c.initialFloorEpoch,c.initialFloorHead]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-GENESIS-V29',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');
 if(initialize&&existsSync(path))throw Error('JOURNAL_ALREADY_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE external_v29_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE external_v29_anchors(revision INTEGER PRIMARY KEY CHECK(revision>0),record TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE external_v29_incident(singleton INTEGER PRIMARY KEY CHECK(singleton=1),receipt TEXT NOT NULL,digest TEXT NOT NULL);');db.prepare('INSERT INTO external_v29_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM external_v29_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function payload(a){return JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-TRANSITION-V29',identity,a.revision,a.previous,a.epoch,a.statusHead,a.sequence,a.snapshotHead,a.anchorDigest]);}
 function validate(a,prior){
 if(!a||Object.keys(a).sort().join(',')!=='anchorDigest,epoch,previous,revision,sequence,signature,snapshotHead,statusHead'||!pos(a.revision)||a.revision!==prior.revision+1||a.previous!==prior.head||!pos(a.epoch)||!pos(a.sequence)||![a.statusHead,a.snapshotHead,a.anchorDigest].every(hex)||a.epoch<prior.epoch||a.sequence<=prior.sequence||(a.epoch===prior.epoch&&a.statusHead!==prior.statusHead))throw Error('TRANSITION_CONFLICT');
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))throw Error('JOURNAL_SIGNATURE');
 const b=Buffer.from(a.signature,'base64url'),p=payload(a);
 if(b.length!==64||b.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},b))throw Error('JOURNAL_SIGNATURE');
 return {...a,head:hash(JSON.stringify([p,a.signature]))};
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM external_v29_identity LIMIT 2').all();
 if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={revision:0,head:genesis,epoch:c.initialFloorEpoch,statusHead:c.initialFloorHead,sequence:0},bytes=0;const members=new Map([[0,prior]]);
 for(const r of db.prepare('SELECT * FROM external_v29_anchors ORDER BY revision').iterate()){
 if(prior.revision>=1000||(bytes+=Buffer.byteLength(r.record))>4*1024*1024)throw Error('LEDGER_LIMIT');
 const next=validate(parse(r.record),prior);
 if(next.revision!==r.revision||next.head!==r.head)throw Error('LEDGER_CONFLICT');
 prior=next;members.set(prior.revision,prior);
 }return {prior,members};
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
 function current(revision,head){
 const {prior,members}=scan();
 if(prior.revision!==revision||prior.head!==head)throw Error('EXTERNAL_FLOOR_CONFLICT');
 const rows=db.prepare('SELECT * FROM external_v29_incident LIMIT 2').all();
 if(rows.length>1)throw Error('INCIDENT_CARDINALITY');
 let incidentDigest=null;
 if(rows.length){
 const r=rows[0];if(r.singleton!==1)throw Error('INCIDENT_IDENTITY');
 incidentDigest=verifyReceipt(parse(r.receipt),prior,members);
 if(r.digest!==incidentDigest)throw Error('INCIDENT_DIGEST');
 }
 return {prior,members,incidentDigest};
 }
 function inspect(revision,head,expectedIncident){
 try{gate();return tx(()=>{
 const {prior,incidentDigest}=current(revision,head);
 if(expectedIncident!==incidentDigest)return deny('INCIDENT_FLOOR_CONFLICT');
 return {state:incidentDigest===null?'VERIFIED_EXTERNAL_JOURNAL_EVIDENCE_ONLY':'QUARANTINED',...prior,identity,incidentDigest,authorization:'DENY'};
 });}catch{return deny('JOURNAL_OR_FLOOR_CONFLICT');}
 }
 function registerConflict(revision,head,expectedIncident,receiptText){
 try{gate();return tx(()=>{
 const {prior,members,incidentDigest}=current(revision,head);
 if(expectedIncident!==incidentDigest)return deny('INCIDENT_FLOOR_CONFLICT');
 const digest=verifyReceipt(parse(receiptText),prior,members);
 if(incidentDigest!==null)return incidentDigest===digest?{state:'QUARANTINED',incidentDigest,identity,authorization:'DENY'}:deny('QUARANTINE_ALREADY_SEALED');
 db.prepare('INSERT INTO external_v29_incident VALUES(1,?,?)').run(receiptText,digest);
 return {state:'QUARANTINED',revision:prior.revision,head:prior.head,incidentDigest:digest,identity,authorization:'DENY'};
 },true);}catch{return deny('CONFLICT_CUSTODY_FAILURE');}
 }
 function advance(revision,head,recordText,snapshotPath,statusPath,checkpointText,anchorText,expectedIncident){
 try{gate();return tx(()=>{
 const {prior,incidentDigest}=current(revision,head);
 if(expectedIncident!==incidentDigest)return deny('INCIDENT_FLOOR_CONFLICT');
 if(incidentDigest!==null)return deny('QUARANTINED');
 if(prior.revision>=1000)return deny('LEDGER_LIMIT');
 if(sameFile(path,snapshotPath)||sameFile(path,statusPath)||sameFile(snapshotPath,statusPath))return deny('SOURCE_ALIAS');
 const a=parse(recordText),next=validate(a,prior);
 const required=prior.revision?JSON.stringify({sequence:prior.sequence,head:prior.snapshotHead}):null;
 const proof=inspectStatusEpochAncestry(snapshotPath,statusPath,c.trustText,c.reviewerPem,c.reviewerPin,c.witnessPem,c.witnessPin,checkpointText,a.sequence,a.snapshotHead,anchorText,c.anchorPem,c.anchorPin,prior.epoch,prior.statusHead,required);
 if(proof.state!=='VERIFIED_STATUS_ANCESTRY_EVIDENCE_ONLY'||proof.epoch!==a.epoch||proof.statusHead!==a.statusHead||proof.anchorDigest!==a.anchorDigest)return deny('ANCESTRY_UNVERIFIED');
 db.prepare('INSERT INTO external_v29_anchors VALUES(?,?,?)').run(next.revision,recordText,next.head);
 return {state:'COMMITTED_EXTERNAL_ANCHOR_EVIDENCE_ONLY',...next,identity,incidentDigest:null,authorization:'DENY'};
 },true);}catch{return deny('ADVANCE_FAILURE');}}
 return Object.freeze({identity,genesis,inspect,advance,registerConflict,close:()=>db.close()});
}
