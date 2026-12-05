// CI-only durable snapshot succession. No operational authorization.
import {createHash,createPublicKey,createPrivateKey,sign,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {signSnapshot,verifySignedSnapshot} from './registry-pin-signed-snapshot-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(k){if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
export function openSnapshotSuccession(path,trustText,reviewerPem,reviewerPin){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const t=parse(trustText),key=createPublicKey(reviewerPem);
 const pins=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,reviewerPin];
 if(![t.identity,...pins].every(hex)||new Set(pins).size!==7||pin(key)!==reviewerPin)throw Error('TRUST_CONFLICT');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-SNAPSHOT-SUCCESSION-IDENTITY-V25',t.identity,...pins]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-SNAPSHOT-SUCCESSION-GENESIS-V25',identity]));
 const db=new DatabaseSync(path);
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
 tx(()=>{db.exec('CREATE TABLE IF NOT EXISTS issuance_v25_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance_v25_snapshots(sequence INTEGER PRIMARY KEY CHECK(sequence>0),challenge TEXT UNIQUE NOT NULL,trust TEXT NOT NULL,status TEXT NOT NULL,expectation TEXT NOT NULL,bundle TEXT NOT NULL,previous TEXT NOT NULL,signature TEXT NOT NULL,head TEXT NOT NULL);');
 const r=db.prepare('SELECT identity FROM issuance_v25_identity WHERE singleton=1').get();
 if(!r){if(db.prepare('SELECT count(*) AS n FROM issuance_v25_snapshots').get().n!==0)throw Error('IDENTITY_MISSING');db.prepare('INSERT INTO issuance_v25_identity VALUES(1,?)').run(identity);}
 else if(r.identity!==identity)throw Error('IDENTITY_CONFLICT');});
 }catch(e){db.close();throw e;}
 function trustMatches(text){const c=parse(text);return c.identity===t.identity&&['issuerPin','authorityPin','attestorPin','sealPin','witnessPin','reviewerPin'].every(k=>c[k]===t[k]);}
 function payload(r){return ['PALACO-CITADEL-SNAPSHOT-SUCCESSION-V25',identity,r.sequence,r.previous,r.challenge,hash(r.trust),hash(r.status),hash(r.expectation),hash(r.bundle)];}
 function validate(r,prior){
 const e=parse(r.expectation);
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
 }return {prior,bytes,seen};
 }
 function inspect(sequence,head){try{return tx(()=>{const {prior}=scan();if(prior.sequence!==sequence||prior.head!==head)return deny('ANCHOR_CONFLICT');return {state:'VERIFIED_EVIDENCE_ONLY',...prior,authorization:'DENY'};});}catch{return deny('LEDGER_CONFLICT');}}
 function issue(incidentPath,statusPath,currentTrust,status,expectation,privatePem,sequence,head){
 try{return tx(()=>{
 const {prior,bytes,seen}=scan();if(prior.sequence!==sequence||prior.head!==head)return deny('ANCHOR_CONFLICT');
 if(sequence>=1000)return deny('LEDGER_LIMIT');
 const e=parse(expectation);if(!hex(e.challenge)||e.snapshotReviewerPin!==reviewerPin||!trustMatches(currentTrust)||e.epoch<prior.epoch||(e.epoch===prior.epoch&&prior.epoch>0&&e.head!==prior.statusHead))return deny('SUCCESSION_CONFLICT');
 if(seen.has(e.challenge))return deny('CHALLENGE_CONSUMED');
 const signer=createPrivateKey(privatePem);if(pin(createPublicKey(signer))!==reviewerPin)return deny('SIGNER_PIN_CONFLICT');
 const result=signSnapshot(incidentPath,statusPath,currentTrust,status,expectation,reviewerPem,privatePem);
 if(result.state!=='SIGNED_EVIDENCE_ONLY')return deny('SNAPSHOT_UNVERIFIED');
 const r={sequence:sequence+1,challenge:e.challenge,trust:currentTrust,status,expectation,bundle:JSON.stringify(result.bundle),previous:head};
 if(bytes+size(r)>32*1024*1024)return deny('LEDGER_LIMIT');
 const p=JSON.stringify(payload(r));r.signature=sign('sha256',Buffer.from(p),{key:signer,dsaEncoding:'ieee-p1363'}).toString('base64url');r.head=hash(JSON.stringify([p,r.signature]));validate(r,prior);
 db.prepare('INSERT INTO issuance_v25_snapshots VALUES(?,?,?,?,?,?,?,?,?)').run(r.sequence,r.challenge,r.trust,r.status,r.expectation,r.bundle,r.previous,r.signature,r.head);
 return {state:'COMMITTED_EVIDENCE_ONLY',sequence:r.sequence,head:r.head,bundle:result.bundle,authorization:'DENY'};
 });}catch{return deny('ISSUANCE_FAILURE');}}
 function recover(challenge,sequence,head){try{return tx(()=>{const {prior}=scan();if(prior.sequence!==sequence||prior.head!==head)return deny('ANCHOR_CONFLICT');const r=db.prepare('SELECT * FROM issuance_v25_snapshots WHERE challenge=?').get(challenge);if(!r)return deny('UNKNOWN_CHALLENGE');return {state:'RECOVERED_EVIDENCE_ONLY',bundle:parse(r.bundle),expectation:r.expectation,trust:r.trust,status:r.status,signature:r.signature,sequence:r.sequence,previous:r.previous,head:r.head,authorization:'DENY'};});}catch{return deny('RECOVERY_FAILURE');}}
 return Object.freeze({genesis,inspect,issue,recover,close:()=>db.close()});
}
