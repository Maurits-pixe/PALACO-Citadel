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

import {signSnapshot,verifySignedSnapshot} from './registry-pin-signed-snapshot-ci.mjs';
function signedFixture(t){
 const f=setup(t),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),pem=publicKey.export({type:'spki',format:'pem'}),priv=privateKey.export({type:'pkcs8',format:'pem'}),pin=hash(publicKey.export({type:'spki',format:'der'}));
 const o=openSnapshotObservation(f.local,f.path);let r;try{r=o.inspect(f.trust,f.status,f.a.epoch,f.a.head);}finally{o.close();}
 assert.equal(r.state,'VERIFIED_OBSERVATION_ONLY');
 const exp={epoch:f.a.epoch,head:f.a.head,challenge:'e'.repeat(64),snapshotReviewerPin:pin,expectedManifestDigest:r.digest};
 const issue=()=>signSnapshot(f.local,f.path,f.trust,f.status,JSON.stringify(exp),pem,priv);
 const check=(bundle,e=exp,trust=f.trust,status=f.status)=>verifySignedSnapshot(trust,status,JSON.stringify(e),pem,JSON.stringify(bundle));
 return {...f,pem,priv,exp,issue,check};
}

import {openSnapshotSuccession} from './registry-pin-snapshot-succession-ci.mjs';
function succession(t){const f=signedFixture(t),path=f.path+'.succession';const open=()=>openSnapshotSuccession(path,f.trust,f.pem,f.exp.snapshotReviewerPin);const issue=(j,sequence=0,head=j.genesis,e=f.exp)=>j.issue(f.local,f.path,f.trust,f.status,JSON.stringify(e),f.priv,sequence,head);return {...f,ledgerPath:path,open,issue};}
test('challenge consumption and exact recovery survive reopen',t=>{const f=succession(t);let j=f.open();const r=f.issue(j);assert.equal(r.state,'COMMITTED_EVIDENCE_ONLY');j.close();j=f.open();try{assert.equal(f.issue(j,r.sequence,r.head).reason,'CHALLENGE_CONSUMED');rmSync(f.local);rmSync(f.path);assert.deepEqual(j.recover(f.exp.challenge,r.sequence,r.head).bundle,r.bundle);assert.equal(j.inspect(r.sequence,r.head).authorization,'DENY');}finally{j.close();}});
test('distinct challenge extends signed succession',t=>{const f=succession(t),j=f.open();try{const a=f.issue(j),b=f.issue(j,a.sequence,a.head,{...f.exp,challenge:'f'.repeat(64)});assert.equal(b.state,'COMMITTED_EVIDENCE_ONLY');assert.equal(b.sequence,2);assert.equal(j.inspect(2,b.head).state,'VERIFIED_EVIDENCE_ONLY');}finally{j.close();}});
test('stale predecessor denied on second connection',t=>{const f=succession(t),j=f.open(),k=f.open();try{assert.equal(f.issue(j).state,'COMMITTED_EVIDENCE_ONLY');assert.equal(f.issue(k).reason,'ANCHOR_CONFLICT');}finally{k.close();j.close();}});
test('deleted suffix conflicts with retained external anchor',t=>{const f=succession(t),j=f.open();try{const a=f.issue(j);assert.equal(a.state,'COMMITTED_EVIDENCE_ONLY');const db=new DatabaseSync(f.ledgerPath);db.exec('DELETE FROM issuance_v25_snapshots');db.close();assert.equal(j.inspect(a.sequence,a.head).reason,'ANCHOR_CONFLICT');}finally{j.close();}});
test('tampered succession signature blocks replay',t=>{const f=succession(t),j=f.open();try{const a=f.issue(j);assert.equal(a.state,'COMMITTED_EVIDENCE_ONLY');const db=new DatabaseSync(f.ledgerPath);db.exec("UPDATE issuance_v25_snapshots SET signature='bad'");db.close();assert.equal(j.inspect(a.sequence,a.head).reason,'LEDGER_CONFLICT');}finally{j.close();}});
test('failed live review does not consume challenge',t=>{const f=succession(t),j=f.open(),db=new DatabaseSync(f.local);try{db.exec("INSERT INTO issuance_v17_incidents VALUES(1,'x','y')");assert.equal(f.issue(j).reason,'SNAPSHOT_UNVERIFIED');db.exec('DELETE FROM issuance_v17_incidents');assert.equal(f.issue(j).state,'COMMITTED_EVIDENCE_ONLY');}finally{db.close();j.close();}});
test('failed insertion rolls back challenge consumption',t=>{const f=succession(t),j=f.open(),db=new DatabaseSync(f.ledgerPath);try{db.exec("CREATE TRIGGER reject_snapshot BEFORE INSERT ON issuance_v25_snapshots BEGIN SELECT RAISE(ABORT,'test'); END");assert.equal(f.issue(j).state,'DENY');db.exec('DROP TRIGGER reject_snapshot');assert.equal(f.issue(j).state,'COMMITTED_EVIDENCE_ONLY');}finally{db.close();j.close();}});
