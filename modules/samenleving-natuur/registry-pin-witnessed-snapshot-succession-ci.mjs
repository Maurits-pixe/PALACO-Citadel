// CI-only durable snapshot succession. No operational authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {verifySignedSnapshot} from './registry-pin-signed-snapshot-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>262144)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(k){if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(k.export({type:'spki',format:'der'}));}
export function inspectWitnessedSuccession(path,trustText,reviewerPem,reviewerPin,witnessPem,witnessPin,checkpointText,expectedSequence,expectedHead){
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
 db.exec('BEGIN');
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

 const {prior}=scan();
 if(!Number.isSafeInteger(expectedSequence)||expectedSequence<1||prior.sequence!==expectedSequence||prior.head!==expectedHead)return deny('ANCHOR_CONFLICT');
 const c=parse(checkpointText);
 if(c.sequence!==prior.sequence||c.head!==prior.head||c.epoch!==prior.epoch||c.statusHead!==prior.statusHead)return deny('CHECKPOINT_CONFLICT');
 const p=JSON.stringify(['PALACO-CITADEL-SUCCESSION-WITNESS-V26',identity,witnessPin,c.sequence,c.head,c.epoch,c.statusHead]);
 if(typeof c.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(c.signature))return deny('WITNESS_SIGNATURE');
 const b=Buffer.from(c.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==c.signature||!verify('sha256',Buffer.from(p),{key:witness,dsaEncoding:'ieee-p1363'},b))return deny('WITNESS_SIGNATURE');
 return {state:'VERIFIED_WITNESSED_EVIDENCE_ONLY',...prior,identity,checkpointDigest:hash(p),authorization:'DENY'};
 }catch{return deny('WITNESSED_LEDGER_FAILURE');}finally{if(db)db.close();}
}
