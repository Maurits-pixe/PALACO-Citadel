// CI-only monotonic signed status ledger. Never authorizes issuance.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {verifyIncidentBundle} from './registry-pin-external-incident-anchor-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
export function openStatusLedger(path,trustText){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const t=parse(trustText),pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin];
 if(![t.identity,...pins].every(hex)||new Set(pins).size!==6)throw Error('TRUST_CONFLICT');
 const reviewer=createPublicKey(t.reviewerPem),witness=createPublicKey(t.witnessPem);
 for(const [k,p] of [[reviewer,t.reviewerPin],[witness,t.witnessPin]])if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==p)throw Error('KEY_PIN');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-STATUS-IDENTITY-V20',t.identity,...pins]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-STATUS-GENESIS-V20',identity]));
 const db=new DatabaseSync(path);
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 function same(){return db.prepare('SELECT identity FROM issuance_v20_identity WHERE singleton=1').get()?.identity===identity;}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
 tx(()=>{
 db.exec('CREATE TABLE IF NOT EXISTS issuance_v20_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance_v20_status(epoch INTEGER PRIMARY KEY CHECK(epoch>0), status_text TEXT NOT NULL, bundle_text TEXT, head TEXT NOT NULL);');
 const r=db.prepare('SELECT identity FROM issuance_v20_identity WHERE singleton=1').get();
 if(!r){if(db.prepare('SELECT count(*) AS n FROM issuance_v20_status').get().n!==0)throw Error('MISSING_IDENTITY');db.prepare('INSERT INTO issuance_v20_identity VALUES(1,?)').run(identity);}
 else if(r.identity!==identity)throw Error('PERSISTED_IDENTITY_CONFLICT');
 });
 }catch(e){db.close();throw e;}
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
 function inspect(epoch,head){try{return tx(()=>{const {prior:r}=scan();if(r.epoch!==epoch||r.head!==head)return deny('ANCHOR_CONFLICT');return {state:r.status==='QUARANTINED'?'QUARANTINED':r.status==='CLEAR'?'VERIFIED_CLEAR_EVIDENCE_ONLY':'UNINITIALIZED',...r,authorization:'DENY'};});}catch{return deny('LEDGER_CONFLICT');}}
 function advance(epoch,head,statusText,bundleText){
 try{return tx(()=>{
 const {prior,bytes}=scan();
 if(prior.epoch!==epoch||prior.head!==head)return deny('STALE_PREDECESSOR');
 if(prior.epoch>=1000)return deny('LEDGER_LIMIT');
 if(typeof statusText!=='string'||(bundleText!==null&&typeof bundleText!=='string')||bytes+Buffer.byteLength(statusText)+(bundleText===null?0:Buffer.byteLength(bundleText))>32*1024*1024)return deny('LEDGER_LIMIT');
 let next;try{next=validate(prior,statusText,bundleText);}catch(e){return deny(e.message==='IRREVERSIBLE_QUARANTINE'?'IRREVERSIBLE_QUARANTINE':'INVALID_TRANSITION');}
 db.prepare('INSERT INTO issuance_v20_status VALUES(?,?,?,?)').run(next.epoch,statusText,bundleText,next.head);
 return {state:'COMMITTED_EVIDENCE_ONLY',...next,authorization:'DENY'};
 });}catch{return deny('LEDGER_FAILURE');}
 }
 return Object.freeze({genesis,identity,inspect,advance,close:()=>db.close()});
}
