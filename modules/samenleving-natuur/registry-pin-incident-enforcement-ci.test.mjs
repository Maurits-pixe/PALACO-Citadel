import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {inspectIncidentEnforcement} from './registry-pin-incident-enforcement-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(x).digest('hex');
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:hash(publicKey.export({type:'spki',format:'der'})),sign:p=>sign('sha256',Buffer.from(JSON.stringify(p)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const w=keys(),r=keys(),identity='a'.repeat(64),p=['PALACO-CITADEL-TEMPORAL-WITNESS-V17',identity,w.pin,1,'b'.repeat(64),100,101,'c'.repeat(64)],q=[...p];q[6]++;
 const evidence=JSON.stringify([{payload:p,signature:w.sign(p)},{payload:q,signature:w.sign(q)}]),digest=hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,evidence]));
 const base={identity,witnessPin:w.pin,reviewerPin:r.pin,issuerPin:'1'.repeat(64),authorityPin:'2'.repeat(64),attestorPin:'3'.repeat(64),sealPin:'4'.repeat(64),witnessPem:w.pem,reviewerPem:r.pem,expectedEpoch:2};
 const bundle={evidence,digest,signature:r.sign(['PALACO-CITADEL-QUARANTINE-ANCHOR-V18',identity,w.pin,r.pin,digest,'QUARANTINED'])};
 const d=mkdtempSync(join(tmpdir(),'citadel-v19-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const path=join(d,'incident.db'),db=new DatabaseSync(path);
 db.exec('CREATE TABLE issuance_v17_identity(singleton INTEGER PRIMARY KEY,identity TEXT); CREATE TABLE issuance_v17_incidents(singleton INTEGER PRIMARY KEY,evidence TEXT,digest TEXT)');
 db.prepare('INSERT INTO issuance_v17_identity VALUES(1,?)').run(identity);db.close();
 function status(state,epoch=2){const incident=state==='CLEAR'?null:digest,p=['PALACO-CITADEL-INCIDENT-STATUS-V19',identity,base.issuerPin,base.authorityPin,base.attestorPin,base.sealPin,w.pin,r.pin,epoch,state,incident];return {trust:{...base,expectedStatusDigest:hash(JSON.stringify(p))},status:{epoch,status:state,incident,signature:r.sign(p)}};}
 function run(x,b=null){return inspectIncidentEnforcement(path,JSON.stringify(x.trust),JSON.stringify(x.status),b===null?null:JSON.stringify(b));}
 function local(){const db=new DatabaseSync(path);try{db.prepare('INSERT INTO issuance_v17_incidents VALUES(1,?,?)').run(evidence,digest);}finally{db.close();}}
 return {path,bundle,status,run,local};
}
test('signed clear status permits evidence-only review',t=>{const f=fixture(t),r=f.run(f.status('CLEAR'));assert.equal(r.state,'VERIFIED_CLEAR_EVIDENCE_ONLY');assert.equal(r.authorization,'DENY');});
test('external quarantine blocks missing local incident',t=>{const f=fixture(t),r=f.run(f.status('QUARANTINED'),f.bundle);assert.equal(r.reason,'LOCAL_QUARANTINE_CONFLICT');assert.equal(r.externalIncident,f.bundle.digest);});
test('matching quarantine remains denied',t=>{const f=fixture(t);f.local();assert.equal(f.run(f.status('QUARANTINED'),f.bundle).reason,'EXTERNAL_QUARANTINE');});
test('clear status cannot override local incident',t=>{const f=fixture(t);f.local();assert.equal(f.run(f.status('CLEAR')).reason,'LOCAL_INCIDENT_PRESENT');});
test('stale signed epoch denied',t=>{const f=fixture(t);assert.equal(f.run(f.status('CLEAR',1)).reason,'STATUS_CONFLICT');});
test('wrong expected status anchor denied',t=>{const f=fixture(t),x=f.status('CLEAR');x.trust.expectedStatusDigest='f'.repeat(64);assert.equal(f.run(x).reason,'STATUS_ANCHOR_CONFLICT');});
test('forged status signature denied',t=>{const f=fixture(t),x=f.status('CLEAR');x.status.signature='bad';assert.equal(f.run(x).reason,'STATUS_SIGNATURE');});
test('missing incident bundle fails closed',t=>{const f=fixture(t);assert.equal(f.run(f.status('QUARANTINED')).reason,'EXTERNAL_INCIDENT_UNVERIFIED');});
test('missing database fails closed',t=>{const f=fixture(t);rmSync(f.path);assert.equal(f.run(f.status('CLEAR')).state,'DENY');});
test('clear status cannot silently ignore supplied incident bundle',t=>{const f=fixture(t);assert.equal(f.run(f.status('CLEAR'),f.bundle).reason,'UNEXPECTED_INCIDENT_BUNDLE');});
