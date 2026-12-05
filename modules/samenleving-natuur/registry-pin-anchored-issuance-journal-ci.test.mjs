import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openPinnedJournal} from './registry-pin-pinned-issuance-journal-ci.mjs';
import {inspectAnchoredJournal} from './registry-pin-anchored-issuance-journal-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),journalId='d'.repeat(64);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),sig:x=>sign('sha256',Buffer.from(JSON.stringify(x)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'citadel-v4-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal.db'),i=keys(),w=keys(),j=openPinnedJournal(path,i.pem,i.pin);
 const reserve=i.sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',i.pin,'reserve',a,b]);
 const r=j.reserve(a,b,reserve);assert.equal(r.state,'RESERVED');j.close();
 const root=hash([hash(['PALACO-CITADEL-JOURNAL-SNAPSHOT-V4',journalId,i.pin]),r.id,a,b,reserve,'RESERVED',null,null]);
 const checkpoint={sequence:2,journalId,count:1,root,signature:w.sig(['PALACO-CITADEL-JOURNAL-ANCHOR-V4',journalId,i.pin,w.pin,2,1,root])};
 const cfg={issuerPem:i.pem,issuerPin:i.pin,witnessPem:w.pem,witnessPin:w.pin,checkpoint,minimumSequence:2,expectedJournalId:journalId};
 return {path,cfg,i,r,inspect:(changes={})=>inspectAnchoredJournal(path,{...cfg,...changes}),sql:s=>{const db=new DatabaseSync(path);try{db.exec(s);}finally{db.close();}}};
}
test('exact signed snapshot verified without authorization',t=>{const f=fixture(t);assert.equal(f.inspect().state,'VERIFIED_EVIDENCE_ONLY');assert.equal(f.inspect().authorization,'DENY');});
test('deleted records fail external snapshot check',t=>{const f=fixture(t);f.sql('DELETE FROM issuance_v3_records');assert.equal(f.inspect().reason,'SNAPSHOT_CONFLICT');});
test('altered stored signature fails before root check',t=>{const f=fixture(t);f.sql("UPDATE issuance_v3_records SET reservation_signature='bad'");assert.equal(f.inspect().reason,'INVALID_RESERVATION');});
test('wrong checkpoint sequence rejected',t=>{const f=fixture(t);assert.equal(f.inspect({minimumSequence:3}).reason,'INVALID_CHECKPOINT');});
test('forged root rejected',t=>{const f=fixture(t);assert.equal(f.inspect({checkpoint:{...f.cfg.checkpoint,root:c}}).reason,'INVALID_CHECKPOINT');});
test('issuer cannot also be witness',t=>{const f=fixture(t);assert.equal(f.inspect({witnessPem:f.i.pem,witnessPin:f.i.pin}).reason,'INVALID_TRUST_CONFIG');});
test('valid later completion still requires fresh external checkpoint',t=>{const f=fixture(t),j=openPinnedJournal(f.path,f.i.pem,f.i.pin);try{assert.equal(j.record(f.r.id,c,f.i.sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',f.i.pin,'record',f.r.id,a,b,c])).state,'RECORDED_EVIDENCE_ONLY');}finally{j.close();}assert.equal(f.inspect().reason,'SNAPSHOT_CONFLICT');});
