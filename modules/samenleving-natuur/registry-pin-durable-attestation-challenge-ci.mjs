// CI-only durable challenge issuance and exact receipt recovery.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {attestCommit,verifyCommitAttestation} from './registry-pin-signed-commit-attestation-ci.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>65536)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
export function openChallengeRegistry(path,configText,attestorPublicPem){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText);
 if(![c.journalId,c.issuerPin,c.expectedGenesis].every(hex))throw Error('INVALID_CONFIG');
 const db=new DatabaseSync(path);
 try{db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS issuance_v12_challenges(challenge TEXT PRIMARY KEY, context TEXT NOT NULL, receipt TEXT NOT NULL, digest TEXT NOT NULL);");}catch(e){db.close();throw e;}
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 function context(expectationText){const e=parse(expectationText);if(!hex(e.challenge)||!Number.isSafeInteger(e.revision)||e.revision<1)throw Error('POPULATED_HISTORY_REQUIRED');return {e,digest:hash(['PALACO-CITADEL-CHALLENGE-V12',configText,expectationText])};}
 function recovered(row,expectationText,digest){
 if(row.context!==digest||row.digest!==hash(['PALACO-CITADEL-CHALLENGE-RECEIPT-V12',digest,row.receipt]))return deny('CHALLENGE_CONFLICT');
 if(verifyCommitAttestation(configText,expectationText,row.receipt,attestorPublicPem).state!=='VERIFIED_EVIDENCE_ONLY')return deny('STORED_RECEIPT_INVALID');
 return {state:'RECOVERED_EVIDENCE_ONLY',receipt:parse(row.receipt),authorization:'DENY'};
 }
 function issue(evidencePath,expectationText,privatePem){
 try{
 const {e,digest}=context(expectationText);
 return tx(()=>{
 const row=db.prepare('SELECT * FROM issuance_v12_challenges WHERE challenge=?').get(e.challenge);
 if(row)return deny('CHALLENGE_CONSUMED');
 const receipt=attestCommit(evidencePath,configText,expectationText,privatePem);
 if(receipt.state!=='SIGNED_EVIDENCE_ONLY')return deny('ATTESTATION_'+receipt.reason);
 const text=JSON.stringify(receipt);
 if(verifyCommitAttestation(configText,expectationText,text,attestorPublicPem).state!=='VERIFIED_EVIDENCE_ONLY')return deny('ATTESTOR_VERIFICATION');
 db.prepare('INSERT INTO issuance_v12_challenges VALUES(?,?,?,?)').run(e.challenge,digest,text,hash(['PALACO-CITADEL-CHALLENGE-RECEIPT-V12',digest,text]));
 return {state:'COMMITTED_EVIDENCE_ONLY',receipt,authorization:'DENY'};
 });
 }catch{return deny('ISSUANCE_FAILURE');}
 }
 function recover(expectationText){
 try{const {e,digest}=context(expectationText);return tx(()=>{const row=db.prepare('SELECT * FROM issuance_v12_challenges WHERE challenge=?').get(e.challenge);return row?recovered(row,expectationText,digest):deny('UNKNOWN_CHALLENGE');});}catch{return deny('RECOVERY_FAILURE');}
 }
 return Object.freeze({issue,recover,close:()=>db.close()});
}
