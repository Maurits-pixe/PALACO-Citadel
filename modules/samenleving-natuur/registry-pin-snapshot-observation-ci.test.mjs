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
 return {path,trust,bundle,open,contract,advance,reviewer:r};
}

import {inspectReadOnlyBoundary} from './registry-pin-read-only-boundary-ci.mjs';
function setup(t){
 const f=fixture(t),j=f.open(),a=f.advance(j,0,j.genesis,'CLEAR');assert.equal(a.state,'COMMITTED_EVIDENCE_ONLY');j.close();
 const p=['PALACO-CITADEL-INCIDENT-STATUS-V19',f.trust.identity,f.trust.issuerPin,f.trust.authorityPin,f.trust.attestorPin,f.trust.sealPin,f.trust.witnessPin,f.trust.reviewerPin,1,'CLEAR',null];
 const trust=JSON.stringify({...f.trust,expectedEpoch:1,expectedStatusDigest:hash(JSON.stringify(p))});
 const status=JSON.stringify({epoch:1,status:'CLEAR',incident:null,signature:f.reviewer.sign(p)});
 const local=f.path+'.local',db=new DatabaseSync(local);
 db.exec('CREATE TABLE issuance_v17_identity(singleton INTEGER PRIMARY KEY,identity TEXT); CREATE TABLE issuance_v17_incidents(singleton INTEGER PRIMARY KEY,evidence TEXT,digest TEXT)');
 db.prepare('INSERT INTO issuance_v17_identity VALUES(1,?)').run(f.trust.identity);db.close();
 return {...f,a,local,trust,status,run:(epoch=a.epoch,head=a.head)=>inspectReadOnlyBoundary(local,f.path,trust,status,epoch,head)};
}

import {openSnapshotObservation} from './registry-pin-snapshot-observation-ci.mjs';
import {renameSync} from 'node:fs';
test('stable databases yield an observed manifest only',t=>{const f=setup(t),o=openSnapshotObservation(f.local,f.path);try{const r=o.inspect(f.trust,f.status,f.a.epoch,f.a.head);assert.equal(r.state,'VERIFIED_OBSERVATION_ONLY');assert.equal(r.authorization,'DENY');assert.equal(r.digest,hash(JSON.stringify(r.manifest)));}finally{o.close();}});
test('incident commit followed by deletion invalidates observation',t=>{const f=setup(t),o=openSnapshotObservation(f.local,f.path),db=new DatabaseSync(f.local);try{db.exec("INSERT INTO issuance_v17_incidents VALUES(1,'x','y')");db.exec('DELETE FROM issuance_v17_incidents');assert.equal(o.inspect(f.trust,f.status,f.a.epoch,f.a.head).reason,'SNAPSHOT_CHANGED');}finally{db.close();o.close();}});
test('status commit invalidates observation',t=>{const f=setup(t),o=openSnapshotObservation(f.local,f.path),j=f.open();try{f.advance(j,f.a.epoch,f.a.head,'CLEAR');assert.equal(o.inspect(f.trust,f.status,f.a.epoch,f.a.head).reason,'SNAPSHOT_CHANGED');}finally{j.close();o.close();}});
test('file replacement invalidates observation',t=>{const f=setup(t),o=openSnapshotObservation(f.local,f.path);try{renameSync(f.local,f.local+'.old');const db=new DatabaseSync(f.local);db.close();assert.equal(o.inspect(f.trust,f.status,f.a.epoch,f.a.head).reason,'SNAPSHOT_CHANGED');}finally{o.close();}});
test('same file cannot represent both roles',t=>{const f=setup(t);assert.throws(()=>openSnapshotObservation(f.path,f.path),/DISTINCT_DATABASES_REQUIRED/);});
test('closed observation cannot verify',t=>{const f=setup(t),o=openSnapshotObservation(f.local,f.path);o.close();assert.equal(o.inspect(f.trust,f.status,f.a.epoch,f.a.head).state,'DENY');});
