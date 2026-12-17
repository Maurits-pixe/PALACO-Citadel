import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openPinnedJournal} from './registry-pin-pinned-issuance-journal-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64);
function keys(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pem=publicKey.export({type:'spki',format:'pem'});
 const pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 return {pem,pin,sig:(action,...fields)=>sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-PINNED-JOURNAL-V3',pin,action,...fields])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};
}
function fixture(t){const d=mkdtempSync(join(tmpdir(),'citadel-v3-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const p=join(d,'journal.db'),k=keys();return {...k,p,open:()=>openPinnedJournal(p,k.pem,k.pin)};}
test('same pin and signed completion survive reopen',t=>{const f=fixture(t);let j=f.open();const r=j.reserve(a,b,f.sig('reserve',a,b));j.close();j=f.open();try{assert.equal(r.state,'RESERVED');assert.equal(j.record(r.id,c,f.sig('record',r.id,a,b,c)).state,'RECORDED_EVIDENCE_ONLY');assert.equal(j.inspect(r.id).state,'RECORDED');assert.equal(j.reserve(a,b,f.sig('reserve',a,b)).state,'DENY');assert.equal(j.record(r.id,c,f.sig('record',r.id,a,b,c)).state,'DENY');}finally{j.close();}});
test('replacement key with matching new configured pin denied',t=>{const f=fixture(t);f.open().close();const k=keys();assert.throws(()=>openPinnedJournal(f.p,k.pem,k.pin),/PERSISTED_PIN_MISMATCH/);});
test('unsigned and altered statements denied',t=>{const f=fixture(t),j=f.open();try{assert.equal(j.reserve(a,b).state,'DENY');assert.equal(j.reserve(a,c,f.sig('reserve',a,b)).state,'DENY');const r=j.reserve(a,b,f.sig('reserve',a,b));assert.equal(j.record(r.id,c).state,'DENY');assert.equal(j.record(r.id,b,f.sig('record',r.id,a,b,c)).state,'DENY');}finally{j.close();}});
test('stored signature tampering blocks inspection and completion',t=>{const f=fixture(t),j=f.open();try{const r=j.reserve(a,b,f.sig('reserve',a,b));const db=new DatabaseSync(f.p);try{db.prepare("UPDATE issuance_v3_records SET reservation_signature='bad' WHERE id=?").run(r.id);}finally{db.close();}assert.equal(j.inspect(r.id).state,'DENY');assert.equal(j.record(r.id,c,f.sig('record',r.id,a,b,c)).state,'DENY');}finally{j.close();}});
test('identity removal with existing rows cannot reinitialize',t=>{const f=fixture(t),j=f.open();j.reserve(a,b,f.sig('reserve',a,b));j.close();const db=new DatabaseSync(f.p);try{db.exec('DELETE FROM issuance_v3_identity');}finally{db.close();}assert.throws(()=>f.open(),/IDENTITY_MISSING/);});
test('open connection denies changed persistent pin',t=>{const f=fixture(t),j=f.open();try{const db=new DatabaseSync(f.p);try{db.prepare('UPDATE issuance_v3_identity SET pin=?').run(a);}finally{db.close();}assert.equal(j.reserve(a,b,f.sig('reserve',a,b)).reason,'IDENTITY_CONFLICT');}finally{j.close();}});
