// CI-only authenticated challenge authority adapter. No production authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {attestCommit,verifyCommitAttestation} from './registry-pin-signed-commit-attestation-ci.mjs';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>65536)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(key){if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(key.export({type:'spki',format:'der'}));}
export function openTransactionalAuthority(path,configText,attestorPem,authorityPem,authorityPin){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 const c=parse(configText),authority=createPublicKey(authorityPem),attestorPin=pin(createPublicKey(attestorPem));
 if(![c.journalId,c.issuerPin,c.expectedGenesis,authorityPin].every(hex)||pin(createPublicKey(c.issuerPem))!==c.issuerPin||pin(authority)!==authorityPin||new Set([authorityPin,attestorPin,c.issuerPin]).size!==3)throw Error('AUTHORITY_PIN_CONFLICT');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const db=new DatabaseSync(path);
 const identity=hash(JSON.stringify([hash(configText),authorityPin,attestorPin]));
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 function same(){return db.prepare('SELECT identity FROM issuance_v14_identity WHERE singleton=1').get()?.identity===identity;}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
 tx(()=>{
 db.exec('CREATE TABLE IF NOT EXISTS issuance_v14_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance_v14_contracts(challenge TEXT PRIMARY KEY, expectation TEXT NOT NULL, contract TEXT NOT NULL, receipt TEXT NOT NULL, issued_at INTEGER NOT NULL);');
 const row=db.prepare('SELECT identity FROM issuance_v14_identity WHERE singleton=1').get();
 if(!row){if(db.prepare('SELECT count(*) AS n FROM issuance_v14_contracts').get().n!==0)throw Error('IDENTITY_MISSING');db.prepare('INSERT INTO issuance_v14_identity VALUES(1,?)').run(identity);}
 else if(row.identity!==identity)throw Error('PERSISTED_AUTHORITY_CONFLICT');
 });
 }catch(e){db.close();throw e;}
 function authenticate(expectationText,contractText,checkTime){
 const e=parse(expectationText),a=parse(contractText);
 if(!hex(e.challenge)||e.attestorPin!==attestorPin||!Number.isSafeInteger(a.notBefore)||!Number.isSafeInteger(a.expiresAt)||a.notBefore<0||a.expiresAt<=a.notBefore||a.expiresAt-a.notBefore>300000)return 'INVALID_CONTRACT';
 const payload=['PALACO-CITADEL-CHALLENGE-AUTHORITY-V13',authorityPin,hash(configText),hash(expectationText),a.notBefore,a.expiresAt];
 if(typeof a.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.signature))return 'INVALID_SIGNATURE';
 const b=Buffer.from(a.signature,'base64url');
 if(b.length!==64||b.toString('base64url')!==a.signature||!verify('sha256',Buffer.from(JSON.stringify(payload)),{key:authority,dsaEncoding:'ieee-p1363'},b))return 'INVALID_SIGNATURE';
 const now=Date.now();
 if(checkTime&&(now<a.notBefore||now>=a.expiresAt))return 'CHALLENGE_OUTSIDE_WINDOW';
 return null;
 }

 function issue(evidencePath,expectationText,contractText,privatePem){
 try{return tx(()=>{
 if(!same())return deny('IDENTITY_CONFLICT');
 const reason=authenticate(expectationText,contractText,true);if(reason)return deny(reason);
 const e=parse(expectationText),a=parse(contractText);
 if(!Number.isSafeInteger(e.revision)||e.revision<1)return deny('POPULATED_HISTORY_REQUIRED');
 if(db.prepare('SELECT challenge FROM issuance_v14_contracts WHERE challenge=?').get(e.challenge))return deny('CHALLENGE_CONSUMED');
 const receipt=attestCommit(evidencePath,configText,expectationText,privatePem);
 if(receipt.state!=='SIGNED_EVIDENCE_ONLY')return deny('ATTESTATION_'+receipt.reason);
 const text=JSON.stringify(receipt);
 if(verifyCommitAttestation(configText,expectationText,text,attestorPem).state!=='VERIFIED_EVIDENCE_ONLY')return deny('ATTESTOR_VERIFICATION');
 const now=Date.now();if(now<a.notBefore||now>=a.expiresAt)return deny('CHALLENGE_OUTSIDE_WINDOW');
 db.prepare('INSERT INTO issuance_v14_contracts VALUES(?,?,?,?,?)').run(e.challenge,expectationText,contractText,text,now);
 return {state:'COMMITTED_EVIDENCE_ONLY',receipt,authorization:'DENY'};
 });}catch{return deny('ISSUANCE_FAILURE');}
 }
 function recover(expectationText,contractText){
 try{return tx(()=>{
 if(!same())return deny('IDENTITY_CONFLICT');
 const reason=authenticate(expectationText,contractText,false);if(reason)return deny(reason);
 const e=parse(expectationText),a=parse(contractText);
 const row=db.prepare('SELECT * FROM issuance_v14_contracts WHERE challenge=?').get(e.challenge);
 if(!row)return deny('UNKNOWN_CHALLENGE');
 if(row.expectation!==expectationText||row.contract!==contractText||!Number.isSafeInteger(row.issued_at)||row.issued_at<a.notBefore||row.issued_at>=a.expiresAt)return deny('STORED_CONTRACT_CONFLICT');
 if(verifyCommitAttestation(configText,expectationText,row.receipt,attestorPem).state!=='VERIFIED_EVIDENCE_ONLY')return deny('STORED_RECEIPT_INVALID');
 return {state:'RECOVERED_EVIDENCE_ONLY',receipt:parse(row.receipt),authorization:'DENY'};
 });}catch{return deny('RECOVERY_FAILURE');}
 }
 return Object.freeze({issue,recover,close:()=>db.close()});
}
