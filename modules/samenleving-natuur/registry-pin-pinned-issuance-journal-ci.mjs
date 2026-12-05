// CI-only v3 journal; distinct schema, no unsigned mutation API.
import {DatabaseSync} from 'node:sqlite';
import {createPublicKey,createHash,verify} from 'node:crypto';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
export function openPinnedJournal(path,publicKey,expectedPin){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const key=createPublicKey(publicKey);
 const pin=createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||pin!==expectedPin)throw Error('KEY_PIN_MISMATCH');
 const db=new DatabaseSync(path);
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
 tx(()=>{
 db.exec("CREATE TABLE IF NOT EXISTS issuance_v3_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), pin TEXT NOT NULL); CREATE TABLE IF NOT EXISTS issuance_v3_records(id TEXT PRIMARY KEY, transition TEXT NOT NULL UNIQUE, capsule TEXT NOT NULL, reservation_signature TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('RESERVED','RECORDED')), mac TEXT, completion_signature TEXT, CHECK((state='RESERVED' AND mac IS NULL AND completion_signature IS NULL) OR (state='RECORDED' AND mac IS NOT NULL AND completion_signature IS NOT NULL)));");
 const row=db.prepare('SELECT pin FROM issuance_v3_identity WHERE singleton=1').get();
 if(!row){
 if(db.prepare('SELECT count(*) AS n FROM issuance_v3_records').get().n!==0)throw Error('IDENTITY_MISSING');
 db.prepare('INSERT INTO issuance_v3_identity VALUES(1,?)').run(pin);
 }else if(row.pin!==pin)throw Error('PERSISTED_PIN_MISMATCH');
 });
 }catch(e){db.close();throw e;}
 function valid(action,fields,sig){
 if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))return false;
 const bytes=Buffer.from(sig,'base64url');
 return bytes.length===64&&bytes.toString('base64url')===sig&&verify('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-PINNED-JOURNAL-V3',pin,action,...fields])),{key,dsaEncoding:'ieee-p1363'},bytes);
 }
 function identity(){return db.prepare('SELECT pin FROM issuance_v3_identity WHERE singleton=1').get()?.pin===pin;}
 function idFor(a,b){return createHash('sha256').update(JSON.stringify(['PALACO-CITADEL-RESERVATION-V3',pin,a,b])).digest('hex');}
 function check(row){
 return row&&hex(row.transition)&&hex(row.capsule)&&row.id===idFor(row.transition,row.capsule)&&valid('reserve',[row.transition,row.capsule],row.reservation_signature)&&(row.state==='RESERVED'&&row.mac===null&&row.completion_signature===null||row.state==='RECORDED'&&hex(row.mac)&&valid('record',[row.id,row.transition,row.capsule,row.mac],row.completion_signature));
 }
 function reserve(a,b,sig){
 if(!hex(a)||!hex(b)||!valid('reserve',[a,b],sig))return deny('INVALID_RESERVATION');
 return tx(()=>{
 if(!identity())return deny('IDENTITY_CONFLICT');
 const id=idFor(a,b);
 if(db.prepare('SELECT id FROM issuance_v3_records WHERE transition=?').get(a))return deny('TRANSITION_EXISTS');
 db.prepare("INSERT INTO issuance_v3_records VALUES(?,?,?,?,'RESERVED',NULL,NULL)").run(id,a,b,sig);
 return {state:'RESERVED',id,authorization:'DENY'};
 });
 }
 function record(id,mac,sig){
 if(!hex(id)||!hex(mac))return deny('INVALID_DIGEST');
 return tx(()=>{
 if(!identity())return deny('IDENTITY_CONFLICT');
 const row=db.prepare('SELECT * FROM issuance_v3_records WHERE id=?').get(id);
 if(!check(row)||row.state!=='RESERVED'||!valid('record',[id,row.transition,row.capsule,mac],sig))return deny('INVALID_COMPLETION');
 db.prepare("UPDATE issuance_v3_records SET state='RECORDED',mac=?,completion_signature=? WHERE id=?").run(mac,sig,id);
 return {state:'RECORDED_EVIDENCE_ONLY',id,authorization:'DENY'};
 });
 }
 function inspect(id){
 if(!hex(id))return deny('INVALID_DIGEST');
 return tx(()=>{
 if(!identity())return deny('IDENTITY_CONFLICT');
 const row=db.prepare('SELECT * FROM issuance_v3_records WHERE id=?').get(id);
 return check(row)?{...row,authorization:'DENY'}:deny('INVALID_OR_MISSING_RECORD');
 });
 }
 return Object.freeze({reserve,record,inspect,close:()=>db.close()});
}
