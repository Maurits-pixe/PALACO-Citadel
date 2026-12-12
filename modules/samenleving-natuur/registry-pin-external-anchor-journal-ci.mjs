// v28 CI-only external anchor journal. No operational authorization.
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
export function openExternalAnchorJournal(path,configText,initialize=false){
 gate();
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),t=parse(c.trustText),pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,c.reviewerPin,c.witnessPin,c.anchorPin,c.journalPin];
 if(![t.identity,...pins,c.initialFloorHead].every(hex)||new Set(pins).size!==10||!pos(c.initialFloorEpoch))throw Error('TRUST_CONFLICT');
 for(const [pem,p] of [[t.reviewerPem,t.reviewerPin],[t.witnessPem,t.witnessPin],[c.reviewerPem,c.reviewerPin],[c.witnessPem,c.witnessPin],[c.anchorPem,c.anchorPin],[c.journalPem,c.journalPin]])if(pin(pem)!==p)throw Error('KEY_PIN');
 const key=createPublicKey(c.journalPem);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-IDENTITY-V28',t.identity,...pins,c.initialFloorEpoch,c.initialFloorHead]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-GENESIS-V28',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');
 if(initialize&&existsSync(path))throw Error('JOURNAL_ALREADY_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE external_v28_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE external_v28_anchors(revision INTEGER PRIMARY KEY CHECK(revision>0),record TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO external_v28_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM external_v28_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function payload(a){return JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-TRANSITION-V28',identity,a.revision,a.previous,a.epoch,a.statusHead,a.sequence,a.snapshotHead,a.anchorDigest]);}
 function validate(a,prior){
 if(!a||Object.keys(a).sort().join(',')!=='anchorDigest,epoch,previous,revision,sequence,signature,snapshotHead,statusHead'||!pos(a.revision)||a.revision!==prior.revision+1||a.previous!==prior.head||!pos(a.epoch)||!pos(a.sequence)||![a.statusHead,a.snapshotHead,a.anchorDigest].every(hex)||a.epoch<prior.epoch||a.sequence<=prior.sequence||(prior.revision&&a.epoch===prior.epoch&&a.statusHead!==prior.statusHead))throw Error('TRANSITION_CONFLICT');
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))throw Error('JOURNAL_SIGNATURE');
 const b=Buffer.from(a.signature,'base64url'),p=payload(a);
 if(b.length!==64||b.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(p),{key,dsaEncoding:'ieee-p1363'},b))throw Error('JOURNAL_SIGNATURE');
 return {...a,head:hash(JSON.stringify([p,a.signature]))};
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM external_v28_identity LIMIT 2').all();
 if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={revision:0,head:genesis,epoch:c.initialFloorEpoch,statusHead:c.initialFloorHead,sequence:0},bytes=0;
 for(const r of db.prepare('SELECT * FROM external_v28_anchors ORDER BY revision').iterate()){
 if(prior.revision>=1000||(bytes+=Buffer.byteLength(r.record))>4*1024*1024)throw Error('LEDGER_LIMIT');
 const next=validate(parse(r.record),prior);
 if(next.revision!==r.revision||next.head!==r.head)throw Error('LEDGER_CONFLICT');
 prior=next;
 }return prior;
 }
 function current(revision,head){const p=scan();if(p.revision!==revision||p.head!==head)throw Error('EXTERNAL_FLOOR_CONFLICT');return p;}
 function inspect(revision,head){try{gate();return tx(()=>({state:'VERIFIED_EXTERNAL_JOURNAL_EVIDENCE_ONLY',...current(revision,head),identity,authorization:'DENY'}));}catch{return deny('JOURNAL_OR_FLOOR_CONFLICT');}}
 function advance(revision,head,recordText,snapshotPath,statusPath,checkpointText,anchorText){
 try{gate();return tx(()=>{
 const prior=current(revision,head);
 if(prior.revision>=1000)return deny('LEDGER_LIMIT');
 if(sameFile(path,snapshotPath)||sameFile(path,statusPath)||sameFile(snapshotPath,statusPath))return deny('SOURCE_ALIAS');
 const a=parse(recordText),next=validate(a,prior);
 const required=prior.revision?JSON.stringify({sequence:prior.sequence,head:prior.snapshotHead}):null;
 const proof=inspectStatusEpochAncestry(snapshotPath,statusPath,c.trustText,c.reviewerPem,c.reviewerPin,c.witnessPem,c.witnessPin,checkpointText,a.sequence,a.snapshotHead,anchorText,c.anchorPem,c.anchorPin,prior.epoch,prior.statusHead,required);
 if(proof.state!=='VERIFIED_STATUS_ANCESTRY_EVIDENCE_ONLY'||proof.epoch!==a.epoch||proof.statusHead!==a.statusHead||proof.anchorDigest!==a.anchorDigest)return deny('ANCESTRY_UNVERIFIED');
 db.prepare('INSERT INTO external_v28_anchors VALUES(?,?,?)').run(next.revision,recordText,next.head);
 return {state:'COMMITTED_EXTERNAL_ANCHOR_EVIDENCE_ONLY',...next,identity,authorization:'DENY'};
 },true);}catch{return deny('ADVANCE_FAILURE');}}
 return Object.freeze({identity,genesis,inspect,advance,close:()=>db.close()});
}
