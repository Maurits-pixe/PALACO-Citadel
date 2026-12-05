// CI-only authenticated challenge authority adapter. No production authorization.
import {createHash,createPublicKey,createPrivateKey,sign,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {attestCommit,verifyCommitAttestation} from './registry-pin-signed-commit-attestation-ci.mjs';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function parse(t){if(typeof t!=='string'||Buffer.byteLength(t)>65536)throw Error('INVALID_TRANSPORT');return JSON.parse(t);}
function pin(key){if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')throw Error('KEY_TYPE');return hash(key.export({type:'spki',format:'der'}));}
export function openQuarantinedAuthority(path,configText,attestorPem,authorityPem,authorityPin,sealPem,sealPin,witnessPem,witnessPin){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 const witness=createPublicKey(witnessPem);
 const c=parse(configText),authority=createPublicKey(authorityPem),attestorPin=pin(createPublicKey(attestorPem)),sealKey=createPublicKey(sealPem);
 if(pin(sealKey)!==sealPin||new Set([sealPin,authorityPin,attestorPin,c.issuerPin]).size!==4)throw Error('SEAL_PIN_CONFLICT');
 if(![c.journalId,c.issuerPin,c.expectedGenesis,authorityPin].every(hex)||pin(createPublicKey(c.issuerPem))!==c.issuerPin||pin(authority)!==authorityPin||new Set([authorityPin,attestorPin,c.issuerPin]).size!==3)throw Error('AUTHORITY_PIN_CONFLICT');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 if(pin(witness)!==witnessPin||new Set([c.issuerPin,authorityPin,attestorPin,sealPin,witnessPin]).size!==5)throw Error('WITNESS_PIN_CONFLICT');
 const db=new DatabaseSync(path);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-WITNESSED-IDENTITY-V17',hash(configText),authorityPin,attestorPin,sealPin,witnessPin]));
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 function same(){return db.prepare('SELECT identity FROM issuance_v17_identity WHERE singleton=1').get()?.identity===identity;}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
 tx(()=>{
 db.exec('CREATE TABLE IF NOT EXISTS issuance_v17_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance_v17_contracts(challenge TEXT PRIMARY KEY, expectation TEXT NOT NULL, contract TEXT NOT NULL, receipt TEXT NOT NULL, issued_at INTEGER NOT NULL, sequence INTEGER NOT NULL UNIQUE CHECK(sequence>0), previous TEXT NOT NULL, seal TEXT NOT NULL, head TEXT NOT NULL, observed_at INTEGER, witness_signature TEXT, witness_head TEXT);');
 db.exec('CREATE TABLE IF NOT EXISTS issuance_v17_incidents(singleton INTEGER PRIMARY KEY CHECK(singleton=1), evidence TEXT NOT NULL, digest TEXT NOT NULL);');
 const row=db.prepare('SELECT identity FROM issuance_v17_identity WHERE singleton=1').get();
 if(!row){if(db.prepare('SELECT count(*) AS n FROM issuance_v17_incidents').get().n!==0||db.prepare('SELECT count(*) AS n FROM issuance_v17_contracts').get().n!==0)throw Error('IDENTITY_MISSING');db.prepare('INSERT INTO issuance_v17_identity VALUES(1,?)').run(identity);}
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

 function genesis(){return hash(JSON.stringify(['PALACO-CITADEL-SEALED-GENESIS-V17',identity]));}
 function payload(row){return ['PALACO-CITADEL-SEALED-RECEIPT-V17',identity,row.sequence,row.previous,row.challenge,hash(row.expectation),hash(row.contract),hash(row.receipt),row.issued_at];}
 function checkRow(row,previous,sequence){
 if(row.sequence!==sequence||row.previous!==previous||!Number.isSafeInteger(row.issued_at)||!hex(row.challenge))return false;
 const e=parse(row.expectation),a=parse(row.contract);
 if(e.challenge!==row.challenge||authenticate(row.expectation,row.contract,false)||row.issued_at<a.notBefore||row.issued_at>=a.expiresAt)return false;
 if(verifyCommitAttestation(configText,row.expectation,row.receipt,attestorPem).state!=='VERIFIED_EVIDENCE_ONLY')return false;
 if(typeof row.seal!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(row.seal))return false;
 const b=Buffer.from(row.seal,'base64url'),p=JSON.stringify(payload(row));
 return b.length===64&&b.toString('base64url')===row.seal&&verify('sha256',Buffer.from(p),{key:sealKey,dsaEncoding:'ieee-p1363'},b)&&row.head===hash(JSON.stringify([p,row.seal]));
 }
 function witnessPayload(row,observedAt,previousWitness){
 return ['PALACO-CITADEL-TEMPORAL-WITNESS-V17',identity,witnessPin,row.sequence,row.head,row.issued_at,observedAt,previousWitness];
 }
 function verifyWitness(row,previousWitness,previousTime){
 if(!Number.isSafeInteger(row.observed_at)||row.observed_at<row.issued_at||row.observed_at<previousTime||row.observed_at-row.issued_at>300000)return false;
 if(typeof row.witness_signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(row.witness_signature))return false;
 const b=Buffer.from(row.witness_signature,'base64url'),p=JSON.stringify(witnessPayload(row,row.observed_at,previousWitness));
 return b.length===64&&b.toString('base64url')===row.witness_signature&&verify('sha256',Buffer.from(p),{key:witness,dsaEncoding:'ieee-p1363'},b)&&row.witness_head===hash(JSON.stringify([p,row.witness_signature]));
 }
 function quarantined(){return !!db.prepare('SELECT singleton FROM issuance_v17_incidents WHERE singleton=1').get();}
 function validClaim(claim){
 if(!claim||!Array.isArray(claim.payload)||claim.payload.length!==8)return false;
 const p=claim.payload;
 if(p[0]!=='PALACO-CITADEL-TEMPORAL-WITNESS-V17'||p[1]!==identity||p[2]!==witnessPin||!Number.isSafeInteger(p[3])||p[3]<1||!hex(p[4])||!Number.isSafeInteger(p[5])||p[5]<0||!Number.isSafeInteger(p[6])||p[6]<p[5]||p[6]-p[5]>300000||!hex(p[7]))return false;
 if(typeof claim.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(claim.signature))return false;
 const b=Buffer.from(claim.signature,'base64url');
 return b.length===64&&b.toString('base64url')===claim.signature&&verify('sha256',Buffer.from(JSON.stringify(p)),{key:witness,dsaEncoding:'ieee-p1363'},b);
 }
 function conflict(a,b){return validClaim(a)&&validClaim(b)&&a.payload[3]===b.payload[3]&&JSON.stringify(a.payload)!==JSON.stringify(b.payload);}
 function reportConflict(firstText,secondText){
 try{return tx(()=>{
 if(!same())return deny('IDENTITY_CONFLICT');
 const a=parse(firstText),b=parse(secondText);
 if(!conflict(a,b))return deny('NO_AUTHENTICATED_CONFLICT');
 if(quarantined())return deny('QUARANTINED');
 const evidence=JSON.stringify([a,b]),digest=hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,evidence]));
 db.prepare('INSERT INTO issuance_v17_incidents VALUES(1,?,?)').run(evidence,digest);
 return {state:'QUARANTINED',digest,authorization:'DENY'};
 });}catch{return deny('INCIDENT_FAILURE');}
 }
 function inspectIncident(){
 try{return tx(()=>{
 if(!same())return deny('IDENTITY_CONFLICT');
 const row=db.prepare('SELECT * FROM issuance_v17_incidents WHERE singleton=1').get();
 if(!row)return deny('NO_INCIDENT');
 const [a,b]=JSON.parse(row.evidence);
 if(row.digest!==hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,row.evidence]))||!conflict(a,b))return deny('INCIDENT_INTEGRITY_CONFLICT');
 return {state:'QUARANTINED',evidence:row.evidence,digest:row.digest,authorization:'DENY'};
 });}catch{return deny('INCIDENT_FAILURE');}
 }
 function scan(){
 let head=genesis(),sequence=0,bytes=0,witnessHead=genesis(),observedAt=0,issuedAt=0,pending=null;
 for(const row of db.prepare('SELECT * FROM issuance_v17_contracts ORDER BY sequence').iterate()){
 if(++sequence>1000||(bytes+=Buffer.byteLength(row.expectation)+Buffer.byteLength(row.contract)+Buffer.byteLength(row.receipt))>32*1024*1024||!checkRow(row,head,sequence))throw Error('CHAIN_CONFLICT');
 if(pending||row.issued_at<issuedAt)throw Error('TEMPORAL_CONFLICT');
 issuedAt=row.issued_at;head=row.head;
 if(row.observed_at===null&&row.witness_signature===null&&row.witness_head===null){pending=row;continue;}
 if(!verifyWitness(row,witnessHead,observedAt))throw Error('TEMPORAL_CONFLICT');
 witnessHead=row.witness_head;observedAt=row.observed_at;
 }
 return {sequence,head,witnessHead,observedAt,issuedAt,pending};
 }
 function inspect(expectedSequence,expectedHead,expectedWitnessHead){
 try{return tx(()=>{if(!same())return deny('IDENTITY_CONFLICT');if(quarantined())return deny('QUARANTINED');const r=scan();if(r.sequence!==expectedSequence||r.head!==expectedHead)return deny('ANCHOR_CONFLICT');if(r.pending||r.witnessHead!==expectedWitnessHead)return deny('WITNESS_ANCHOR_CONFLICT');return {state:'VERIFIED_EVIDENCE_ONLY',sequence:r.sequence,head:r.head,witnessHead:r.witnessHead,observedAt:r.observedAt,authorization:'DENY'};});}catch{return deny('CHAIN_CONFLICT');}
 }
 function issue(evidencePath,expectationText,contractText,privatePem,sealPrivatePem,expectedSequence,expectedHead,expectedWitnessHead){
 try{return tx(()=>{
 if(!same())return deny('IDENTITY_CONFLICT');
 if(quarantined())return deny('QUARANTINED');
 const prior=scan();if(prior.sequence!==expectedSequence||prior.head!==expectedHead)return deny('ANCHOR_CONFLICT');
 if(prior.pending||prior.witnessHead!==expectedWitnessHead)return deny('WITNESS_ANCHOR_CONFLICT');
 if(prior.sequence>=1000)return deny('CHAIN_LIMIT');
 const signer=createPrivateKey(sealPrivatePem);if(pin(createPublicKey(signer))!==sealPin)return deny('SEAL_PIN_CONFLICT');
 const reason=authenticate(expectationText,contractText,true);if(reason)return deny(reason);
 const e=parse(expectationText),a=parse(contractText);
 if(!Number.isSafeInteger(e.revision)||e.revision<1)return deny('POPULATED_HISTORY_REQUIRED');
 if(db.prepare('SELECT challenge FROM issuance_v17_contracts WHERE challenge=?').get(e.challenge))return deny('CHALLENGE_CONSUMED');
 const receipt=attestCommit(evidencePath,configText,expectationText,privatePem);
 if(receipt.state!=='SIGNED_EVIDENCE_ONLY')return deny('ATTESTATION_'+receipt.reason);
 const text=JSON.stringify(receipt);
 if(verifyCommitAttestation(configText,expectationText,text,attestorPem).state!=='VERIFIED_EVIDENCE_ONLY')return deny('ATTESTOR_VERIFICATION');
 const now=Date.now();if(now<a.notBefore||now>=a.expiresAt)return deny('CHALLENGE_OUTSIDE_WINDOW');
 if(now<prior.issuedAt)return deny('LOCAL_TIME_ROLLBACK');
 const row={challenge:e.challenge,expectation:expectationText,contract:contractText,receipt:text,issued_at:now,sequence:prior.sequence+1,previous:prior.head};
 const p=JSON.stringify(payload(row));row.seal=sign('sha256',Buffer.from(p),{key:signer,dsaEncoding:'ieee-p1363'}).toString('base64url');row.head=hash(JSON.stringify([p,row.seal]));
 if(!checkRow(row,prior.head,row.sequence))return deny('SEAL_VERIFICATION');
 db.prepare('INSERT INTO issuance_v17_contracts(challenge,expectation,contract,receipt,issued_at,sequence,previous,seal,head) VALUES(?,?,?,?,?,?,?,?,?)').run(row.challenge,row.expectation,row.contract,row.receipt,row.issued_at,row.sequence,row.previous,row.seal,row.head);
 return {state:'PENDING_WITNESS',receipt,sequence:row.sequence,head:row.head,issuedAt:row.issued_at,previousWitness:prior.witnessHead,authorization:'DENY'};
 });}catch{return deny('ISSUANCE_FAILURE');}
 }
 function recover(expectationText,contractText,expectedSequence,expectedHead,expectedWitnessHead){
 try{return tx(()=>{
 if(!same())return deny('IDENTITY_CONFLICT');
 if(quarantined())return deny('QUARANTINED');
 const prior=scan();if(prior.sequence!==expectedSequence||prior.head!==expectedHead)return deny('ANCHOR_CONFLICT');
 if(prior.pending||prior.witnessHead!==expectedWitnessHead)return deny('WITNESS_ANCHOR_CONFLICT');
 const reason=authenticate(expectationText,contractText,false);if(reason)return deny(reason);
 const e=parse(expectationText),a=parse(contractText);
 const row=db.prepare('SELECT * FROM issuance_v17_contracts WHERE challenge=?').get(e.challenge);
 if(!row)return deny('UNKNOWN_CHALLENGE');
 if(row.expectation!==expectationText||row.contract!==contractText||!Number.isSafeInteger(row.issued_at)||row.issued_at<a.notBefore||row.issued_at>=a.expiresAt)return deny('STORED_CONTRACT_CONFLICT');
 if(verifyCommitAttestation(configText,expectationText,row.receipt,attestorPem).state!=='VERIFIED_EVIDENCE_ONLY')return deny('STORED_RECEIPT_INVALID');
 return {state:'RECOVERED_EVIDENCE_ONLY',receipt:parse(row.receipt),authorization:'DENY'};
 });}catch{return deny('RECOVERY_FAILURE');}
 }
 function pendingClaim(expectedSequence,expectedHead,expectedWitnessHead,observedAt){
 try{return tx(()=>{if(!same())return deny('IDENTITY_CONFLICT');if(quarantined())return deny('QUARANTINED');const r=scan();
 if(!r.pending||r.sequence!==expectedSequence||r.head!==expectedHead||r.witnessHead!==expectedWitnessHead)return deny('ANCHOR_CONFLICT');
 if(!Number.isSafeInteger(observedAt)||observedAt<r.pending.issued_at||observedAt<r.observedAt||observedAt-r.pending.issued_at>300000)return deny('TEMPORAL_CONFLICT');
 return {state:'PENDING_EVIDENCE_ONLY',payload:witnessPayload(r.pending,observedAt,r.witnessHead),authorization:'DENY'};
 });}catch{return deny('CHAIN_CONFLICT');}
 }
 function finalize(expectedSequence,expectedHead,expectedWitnessHead,observedAt,signature){
 try{return tx(()=>{if(!same())return deny('IDENTITY_CONFLICT');if(quarantined())return deny('QUARANTINED');const r=scan();
 if(!r.pending||r.sequence!==expectedSequence||r.head!==expectedHead||r.witnessHead!==expectedWitnessHead)return deny('ANCHOR_CONFLICT');
 const row={...r.pending,observed_at:observedAt,witness_signature:signature};
 row.witness_head=hash(JSON.stringify([JSON.stringify(witnessPayload(row,observedAt,r.witnessHead)),signature]));
 if(!verifyWitness(row,r.witnessHead,r.observedAt))return deny('TEMPORAL_CONFLICT');
 const result=db.prepare('UPDATE issuance_v17_contracts SET observed_at=?,witness_signature=?,witness_head=? WHERE sequence=? AND head=? AND observed_at IS NULL AND witness_signature IS NULL AND witness_head IS NULL').run(observedAt,signature,row.witness_head,row.sequence,row.head);
 if(result.changes!==1)throw Error('CAS_CONFLICT');
 return {state:'COMMITTED_EVIDENCE_ONLY',sequence:row.sequence,head:row.head,witnessHead:row.witness_head,authorization:'DENY'};
 });}catch{return deny('FINALIZATION_FAILURE');}
 }
 return Object.freeze({issue,recover,inspect,pendingClaim,finalize,genesis,reportConflict,inspectIncident,close:()=>db.close()});
}
