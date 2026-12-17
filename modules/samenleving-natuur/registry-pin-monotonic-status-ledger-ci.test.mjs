import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openStatusLedger} from './registry-pin-monotonic-status-ledger-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(x).digest('hex');
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:hash(publicKey.export({type:'spki',format:'der'})),sign:p=>sign('sha256',Buffer.from(JSON.stringify(p)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const w=keys(),r=keys(),identity='a'.repeat(64),p=['PALACO-CITADEL-TEMPORAL-WITNESS-V17',identity,w.pin,1,'b'.repeat(64),100,101,'c'.repeat(64)],q=[...p];q[6]++;
 const evidence=JSON.stringify([{payload:p,signature:w.sign(p)},{payload:q,signature:w.sign(q)}]),digest=hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,evidence]));
 const trust={identity,witnessPin:w.pin,reviewerPin:r.pin,issuerPin:'1'.repeat(64),authorityPin:'2'.repeat(64),attestorPin:'3'.repeat(64),sealPin:'4'.repeat(64),witnessPem:w.pem,reviewerPem:r.pem};
 const bundle=JSON.stringify({evidence,digest,signature:r.sign(['PALACO-CITADEL-QUARANTINE-ANCHOR-V18',identity,w.pin,r.pin,digest,'QUARANTINED'])});
 const d=mkdtempSync(join(tmpdir(),'citadel-v20-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const path=join(d,'status.db');
 const open=()=>openStatusLedger(path,JSON.stringify(trust));
 function contract(j,epoch,previous,status,b=status==='CLEAR'?null:bundle){
 const incident=status==='CLEAR'?null:digest,p=['PALACO-CITADEL-STATUS-TRANSITION-V20',j.identity,epoch,previous,status,incident,b===null?null:hash(b)];
 return JSON.stringify({epoch,previous,status,incident,signature:r.sign(p)});
 }
 function advance(j,epoch,head,status,b=status==='CLEAR'?null:bundle){return j.advance(epoch,head,contract(j,epoch+1,head,status,b),b);}
 return {path,trust,bundle,open,contract,advance};
}
test('clear and quarantine chain survives reopen',t=>{const f=fixture(t);let j=f.open();const a=f.advance(j,0,j.genesis,'CLEAR'),b=f.advance(j,a.epoch,a.head,'QUARANTINED');assert.equal(b.state,'COMMITTED_EVIDENCE_ONLY');j.close();j=f.open();try{assert.equal(j.inspect(b.epoch,b.head).state,'QUARANTINED');assert.equal(j.inspect(b.epoch,b.head).authorization,'DENY');}finally{j.close();}});
test('valid signed clear cannot release quarantine',t=>{const f=fixture(t),j=f.open();try{const a=f.advance(j,0,j.genesis,'QUARANTINED');assert.equal(f.advance(j,a.epoch,a.head,'CLEAR').reason,'IRREVERSIBLE_QUARANTINE');assert.equal(j.inspect(a.epoch,a.head).state,'QUARANTINED');}finally{j.close();}});
test('second connection rejects stale predecessor',t=>{const f=fixture(t),j=f.open(),k=f.open();try{assert.equal(f.advance(j,0,j.genesis,'CLEAR').state,'COMMITTED_EVIDENCE_ONLY');assert.equal(f.advance(k,0,k.genesis,'CLEAR').reason,'STALE_PREDECESSOR');}finally{k.close();j.close();}});
test('quarantine requires valid incident bundle',t=>{const f=fixture(t),j=f.open();try{assert.equal(f.advance(j,0,j.genesis,'QUARANTINED','{}').reason,'INVALID_TRANSITION');assert.equal(j.inspect(0,j.genesis).state,'UNINITIALIZED');}finally{j.close();}});
test('forged status signature rejected',t=>{const f=fixture(t),j=f.open();try{const s=JSON.parse(f.contract(j,1,j.genesis,'CLEAR'));s.signature='bad';assert.equal(j.advance(0,j.genesis,JSON.stringify(s),null).reason,'INVALID_TRANSITION');}finally{j.close();}});
test('deleted suffix conflicts with retained external anchor',t=>{const f=fixture(t),j=f.open();try{const a=f.advance(j,0,j.genesis,'CLEAR'),b=f.advance(j,a.epoch,a.head,'QUARANTINED');const db=new DatabaseSync(f.path);db.exec('DELETE FROM issuance_v20_status WHERE epoch=2');db.close();assert.equal(j.inspect(b.epoch,b.head).reason,'ANCHOR_CONFLICT');}finally{j.close();}});
test('tampered history blocks further advance',t=>{const f=fixture(t),j=f.open();try{const a=f.advance(j,0,j.genesis,'CLEAR');const db=new DatabaseSync(f.path);db.exec("UPDATE issuance_v20_status SET status_text='{}'");db.close();assert.equal(j.inspect(a.epoch,a.head).reason,'LEDGER_CONFLICT');assert.equal(f.advance(j,a.epoch,a.head,'CLEAR').state,'DENY');}finally{j.close();}});
test('signed repeated quarantine preserves original incident',t=>{const f=fixture(t),j=f.open();try{const a=f.advance(j,0,j.genesis,'QUARANTINED'),b=f.advance(j,a.epoch,a.head,'QUARANTINED');assert.equal(b.state,'COMMITTED_EVIDENCE_ONLY');assert.equal(b.incident,a.incident);assert.equal(j.inspect(2,b.head).state,'QUARANTINED');}finally{j.close();}});
