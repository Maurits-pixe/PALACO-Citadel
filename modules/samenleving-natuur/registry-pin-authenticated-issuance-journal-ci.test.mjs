import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openAuthenticatedJournal} from './registry-pin-authenticated-issuance-journal-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64);
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'citadel-auth-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal.db');
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pem=publicKey.export({type:'spki',format:'pem'});
 const pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const sig=(action,...fields)=>sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-AUTH-JOURNAL-V2',pin,action,...fields])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 return {path,pem,pin,sig,open:()=>openAuthenticatedJournal(path,pem,pin)};
}
test('signed reservation and completion survive reopen',t=>{const f=fixture(t);let j=f.open();const r=j.reserve(a,b,f.sig('reserve',a,b));j.close();j=f.open();try{assert.equal(r.state,'RESERVED');assert.equal(j.record(r.id,c,f.sig('record',r.id,a,b,c)).state,'RECORDED_EVIDENCE_ONLY');assert.equal(j.record(r.id,c,f.sig('record',r.id,a,b,c)).state,'DENY');}finally{j.close();}});
test('altered reservation and unsigned requests denied',t=>{const f=fixture(t),j=f.open();try{assert.equal(j.reserve(a,c,f.sig('reserve',a,b)).reason,'INVALID_SIGNATURE');assert.equal(j.reserve(a,b,'').state,'DENY');}finally{j.close();}});
test('altered MAC and cross-action signatures denied',t=>{const f=fixture(t),j=f.open();try{const r=j.reserve(a,b,f.sig('reserve',a,b));assert.equal(j.record(r.id,b,f.sig('record',r.id,a,b,c)).reason,'INVALID_SIGNATURE');assert.equal(j.record(r.id,c,f.sig('reserve',a,b)).reason,'INVALID_SIGNATURE');assert.equal(j.inspect(r.id).state,'RESERVED');}finally{j.close();}});
test('incorrect configured key pin denied',t=>{const f=fixture(t);assert.throws(()=>openAuthenticatedJournal(f.path,f.pem,a),/KEY_PIN_MISMATCH/);});
test('foreign signer cannot reserve',t=>{const f=fixture(t),g=fixture(t),j=f.open();try{assert.equal(j.reserve(a,b,g.sig('reserve',a,b)).reason,'INVALID_SIGNATURE');}finally{j.close();}});
