import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {emptyGenesis,openEvidenceCas,inspectEvidenceHistory} from './registry-pin-evidence-root-cas-ci.mjs';
import {attestCommit,verifyCommitAttestation} from './registry-pin-signed-commit-attestation-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pub:publicKey.export({type:'spki',format:'pem'}),priv:privateKey.export({type:'pkcs8',format:'pem'}),pin:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'citadel-v11-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal.db'),i=keys(),a=keys(),journalId='a'.repeat(64),g=emptyGenesis(journalId,i.pin);
 const cfg=JSON.stringify({journalId,issuerPin:i.pin,issuerPem:i.pub,expectedGenesis:g.pair});
 openEvidenceCas(path,cfg).close();
 const r=inspectEvidenceHistory(path,cfg,0,g.pair);assert.equal(r.state,'VERIFIED_EVIDENCE_ONLY');
 const exp={revision:0,pair:g.pair,evidenceHead:r.evidenceHead,attestorPin:a.pin,challenge:'b'.repeat(64)};
 const issue=(e=exp,k=a.priv)=>attestCommit(path,cfg,JSON.stringify(e),k);
 const check=(receipt,e=exp,k=a.pub)=>verifyCommitAttestation(cfg,JSON.stringify(e),JSON.stringify(receipt),k);
 return {i,a,exp,issue,check,path};
}
test('distinct attestor signs verified genesis readback',t=>{const f=fixture(t),r=f.issue();assert.equal(r.state,'SIGNED_EVIDENCE_ONLY');assert.equal(f.check(r).state,'VERIFIED_EVIDENCE_ONLY');assert.equal(f.check(r).authorization,'DENY');});
test('wrong evidence head cannot be signed',t=>{const f=fixture(t);assert.equal(f.issue({...f.exp,evidenceHead:'c'.repeat(64)}).reason,'READBACK_CONFLICT');});
test('wrong revision cannot be signed',t=>{const f=fixture(t);assert.equal(f.issue({...f.exp,revision:1}).reason,'READBACK_CONFLICT');});
test('issuer cannot double as attestor',t=>{const f=fixture(t);assert.equal(f.issue({...f.exp,attestorPin:f.i.pin},f.i.priv).state,'DENY');});
test('foreign private key denied',t=>{const f=fixture(t);assert.equal(f.issue(f.exp,keys().priv).reason,'ATTESTOR_PIN');});
test('challenge substitution denied',t=>{const f=fixture(t);assert.equal(f.check(f.issue(),{...f.exp,challenge:'c'.repeat(64)}).reason,'ATTESTATION_CONTEXT');});
test('modified signature denied',t=>{const f=fixture(t),r=f.issue();assert.equal(f.check({...r,signature:'bad'}).reason,'INVALID_SIGNATURE');});
test('foreign public key denied',t=>{const f=fixture(t);assert.equal(f.check(f.issue(),f.exp,keys().pub).reason,'ATTESTOR_PIN');});
test('missing database does not produce signature',t=>{const f=fixture(t);rmSync(f.path);assert.equal(f.issue().reason,'READBACK_CONFLICT');});
