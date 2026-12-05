// Disposable CI-only durable reservation journal; never grants authorization.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
const hex=/^[a-f0-9]{64}$/;
export function openIssuanceJournal(path) {
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1') throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:') throw Error('DURABLE_PATH_REQUIRED');
 const db=new DatabaseSync(path);
 db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS reservations(id TEXT PRIMARY KEY, transition TEXT NOT NULL UNIQUE, capsule TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('RESERVED','RECORDED')), mac TEXT);");
 const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}
 function reserve(transition,capsule){
 if(typeof transition!=='string'||typeof capsule!=='string'||!hex.test(transition)||!hex.test(capsule))return deny('INVALID_DIGEST');
 const id=createHash('sha256').update('PALACO-CITADEL-RESERVATION-V1|'+transition+'|'+capsule).digest('hex');
 return tx(()=>{
 const old=db.prepare('SELECT * FROM reservations WHERE transition=?').get(transition);
 if(old)return deny(old.id===id?'ALREADY_RESERVED':'TRANSITION_CONFLICT');
 db.prepare("INSERT INTO reservations VALUES(?,?,?,'RESERVED',NULL)").run(id,transition,capsule);
 return {state:'RESERVED',id,authorization:'DENY'};
 });
 }
 function record(id,mac){
 if(typeof id!=='string'||typeof mac!=='string'||!hex.test(id)||!hex.test(mac))return deny('INVALID_DIGEST');
 return tx(()=>{
 const n=db.prepare("UPDATE reservations SET state='RECORDED',mac=? WHERE id=? AND state='RESERVED'").run(mac,id).changes;
 return n===1?{state:'RECORDED_EVIDENCE_ONLY',id,authorization:'DENY'}:deny('NOT_PENDING');
 });
 }
 function inspect(id){
 if(typeof id!=='string'||!hex.test(id))return deny('INVALID_DIGEST');
 const row=db.prepare('SELECT id,transition,capsule,state,mac FROM reservations WHERE id=?').get(id);
 return row?{...row,authorization:'DENY'}:deny('NOT_FOUND');
 }
 return Object.freeze({reserve,record,inspect,close:()=>db.close()});
}
