import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {verifyIncidentBundle,reconcileIncident} from './registry-pin-external-incident-anchor-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(x).digest('hex');
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:hash(publicKey.export({type:'spki',format:'der'})),sign:p=>sign('sha256',Buffer.from(JSON.stringify(p)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const w=keys(),r=keys(),identity='a'.repeat(64),p=['PALACO-CITADEL-TEMPORAL-WITNESS-V17',identity,w.pin,1,'b'.repeat(64),100,101,'c'.repeat(64)],q=[...p];q[6]++;
 const evidence=JSON.stringify([{payload:p,signature:w.sign(p)},{payload:q,signature:w.sign(q)}]);
 const digest=hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,evidence]));
 const trust={identity,witnessPin:w.pin,reviewerPin:r.pin,issuerPin:'1'.repeat(64),authorityPin:'2'.repeat(64),attestorPin:'3'.repeat(64),sealPin:'4'.repeat(64),expectedIncident:digest,witnessPem:w.pem,reviewerPem:r.pem};
 const bundle={evidence,digest,signature:r.sign(['PALACO-CITADEL-QUARANTINE-ANCHOR-V18',identity,w.pin,r.pin,digest,'QUARANTINED'])};
 const d=mkdtempSync(join(tmpdir(),'citadel-v18-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const path=join(d,'incident.db'),db=new DatabaseSync(path);
 db.exec('CREATE TABLE issuance_v17_identity(singleton INTEGER PRIMARY KEY,identity TEXT); CREATE TABLE issuance_v17_incidents(singleton INTEGER PRIMARY KEY,evidence TEXT,digest TEXT)');
 db.prepare('INSERT INTO issuance_v17_identity VALUES(1,?)').run(identity);db.prepare('INSERT INTO issuance_v17_incidents VALUES(1,?,?)').run(evidence,digest);db.close();
 return {path,trust,bundle,check:(b=bundle,c=trust)=>verifyIncidentBundle(JSON.stringify(c),JSON.stringify(b)),reconcile:()=>reconcileIncident(path,JSON.stringify(trust),JSON.stringify(bundle))};
}
test('portable incident bundle and local reconciliation',t=>{const f=fixture(t);assert.equal(f.check().state,'VERIFIED_QUARANTINE_EVIDENCE');assert.equal(f.reconcile().localMatch,true);assert.equal(f.reconcile().authorization,'DENY');});
test('deleted local incident conflicts with retained external bundle',t=>{const f=fixture(t),db=new DatabaseSync(f.path);db.exec('DELETE FROM issuance_v17_incidents');db.close();assert.equal(f.reconcile().reason,'LOCAL_QUARANTINE_CONFLICT');});
test('modified local evidence conflicts',t=>{const f=fixture(t),db=new DatabaseSync(f.path);db.exec("UPDATE issuance_v17_incidents SET evidence='[]'");db.close();assert.equal(f.reconcile().reason,'LOCAL_QUARANTINE_CONFLICT');});
test('wrong external expected digest denied',t=>{const f=fixture(t);assert.equal(f.check(f.bundle,{...f.trust,expectedIncident:'f'.repeat(64)}).reason,'INCIDENT_ANCHOR_CONFLICT');});
test('invalid reviewer signature denied',t=>{const f=fixture(t);assert.equal(f.check({...f.bundle,signature:'bad'}).reason,'REVIEWER_SIGNATURE');});
test('reviewer cannot reuse witness identity',t=>{const f=fixture(t);assert.equal(f.check(f.bundle,{...f.trust,reviewerPin:f.trust.witnessPin}).reason,'TRUST_CONFLICT');});
test('invalid witness signature denied',t=>{const f=fixture(t),a=JSON.parse(f.bundle.evidence);a[0].signature='bad';assert.equal(f.check({...f.bundle,evidence:JSON.stringify(a)}).reason,'NO_AUTHENTICATED_CONFLICT');});
test('missing database does not erase external incident',t=>{const f=fixture(t);rmSync(f.path);const r=f.reconcile();assert.equal(r.reason,'LOCAL_QUARANTINE_UNAVAILABLE');assert.equal(r.externalIncident,f.bundle.digest);});
