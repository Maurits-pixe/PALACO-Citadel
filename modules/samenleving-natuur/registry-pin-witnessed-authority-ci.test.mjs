import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {sparseRoot} from './registry-pin-sparse-issuance-transition-ci.mjs';
import {uniquenessRoot,pairedRoot} from './registry-pin-dual-index-issuance-ci.mjs';
import {emptyGenesis,openEvidenceCas,inspectEvidenceHistory} from './registry-pin-evidence-root-cas-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),journalId='d'.repeat(64);
function pathFor(domain,v){let r=hash(['PALACO-CITADEL-'+domain+'-EMPTY-'+v]);const s=[];for(let i=0;i<256;i++){s.push(r);r=hash(['PALACO-CITADEL-'+domain+'-NODE-'+v,r,r]);}return s;}
function fixture(t){
 const d=mkdtempSync(join(tmpdir(),'citadel-v9-'));t.after(()=>rmSync(d,{recursive:true,force:true}));
 const path=join(d,'root.db'),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const issuerPem=publicKey.export({type:'spki',format:'pem'}),issuerPin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const g=emptyGenesis(journalId,issuerPin),cfg={journalId,issuerPem,issuerPin,expectedGenesis:g.pair};
 const id=hash(['PALACO-CITADEL-RESERVATION-V3',issuerPin,a,b]),sig=sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'reserve',a,b])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const row=[id,a,b,sig,'RESERVED',null,null],siblings=pathFor('SPARSE','V7'),indexSiblings=pathFor('UNIQUE','V8');
 const recordRoot=sparseRoot(id,row,siblings),indexRoot=uniquenessRoot(a,id,indexSiblings);
 const req={expectedRevision:0,previousPair:g.pair,recordRoot,indexRoot,pair:pairedRoot(journalId,issuerPin,recordRoot,indexRoot)};
 const proof=JSON.stringify({record:{id,before:null,after:row,siblings},indexSiblings});
 return {path,cfg,g,req,proof,open:()=>openEvidenceCas(path,JSON.stringify(cfg))};
}

import {openChallengeRegistry} from './registry-pin-durable-attestation-challenge-ci.mjs';
function populated(t){
 const f=fixture(t),j=f.open();try{assert.equal(j.advance(JSON.stringify(f.req),f.proof).state,'COMMITTED_EVIDENCE_ONLY');}finally{j.close();}
 const cfg=JSON.stringify(f.cfg),r=inspectEvidenceHistory(f.path,cfg,1,f.req.pair);assert.equal(r.state,'VERIFIED_EVIDENCE_ONLY');
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=publicKey.export({type:'spki',format:'pem'}),priv=privateKey.export({type:'pkcs8',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const exp={revision:1,pair:f.req.pair,evidenceHead:r.evidenceHead,attestorPin:pin,challenge:b};
 const registry=f.path+'.challenges';
 return {...f,exp,registry,pub,priv,openRegistry:()=>openChallengeRegistry(registry,cfg,pub)};
}

import {openWitnessedAuthority} from './registry-pin-witnessed-authority-ci.mjs';
function authorityFixture(t){
 const f=populated(t),cfg=JSON.stringify(f.cfg),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=publicKey.export({type:'spki',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const digest=x=>createHash('sha256').update(x).digest('hex');
 const contract=(e,notBefore=Date.now()-1000,expiresAt=Date.now()+60000)=>JSON.stringify({notBefore,expiresAt,signature:sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-CHALLENGE-AUTHORITY-V13',pin,digest(cfg),digest(e),notBefore,expiresAt])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')});
 return {...f,cfg,pin,authorityPub:pub,contract,openAuthority:()=>openWitnessedAuthority(f.registry,cfg,f.pub,pub,pin)};
}


function witnessed(t){
 const f=authorityFixture(t);
 function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pub:publicKey.export({type:'spki',format:'pem'}),priv:privateKey,pin:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};}
 const s=keys(),w=keys(),e=JSON.stringify(f.exp),a=f.contract(e);
 const open=()=>openWitnessedAuthority(f.registry,f.cfg,f.pub,f.authorityPub,f.pin,s.pub,s.pin,w.pub,w.pin);
 function issue(j){return j.issue(f.path,e,a,f.priv,s.priv.export({type:'pkcs8',format:'pem'}),0,j.genesis(),j.genesis());}
 function signature(payload){return sign('sha256',Buffer.from(JSON.stringify(payload)),{key:w.priv,dsaEncoding:'ieee-p1363'}).toString('base64url');}
 function finish(j,r){const p=j.pendingClaim(r.sequence,r.head,r.previousWitness,r.issuedAt);assert.equal(p.state,'PENDING_EVIDENCE_ONLY');return j.finalize(r.sequence,r.head,r.previousWitness,r.issuedAt,signature(p.payload));}
 return {...f,s,w,e,a,open,issue,signature,finish};
}
test('pending receipt survives reopen and external witness finalizes it',t=>{const f=witnessed(t);let j=f.open();const r=f.issue(j);assert.equal(r.state,'PENDING_WITNESS');j.close();j=f.open();try{assert.equal(j.inspect(r.sequence,r.head,r.previousWitness).reason,'WITNESS_ANCHOR_CONFLICT');const z=f.finish(j,r);assert.equal(z.state,'COMMITTED_EVIDENCE_ONLY');assert.equal(j.inspect(z.sequence,z.head,z.witnessHead).state,'VERIFIED_EVIDENCE_ONLY');assert.deepEqual(j.recover(f.e,f.a,z.sequence,z.head,z.witnessHead).receipt,r.receipt);}finally{j.close();}});
test('invalid witness signature cannot finalize pending receipt',t=>{const f=witnessed(t),j=f.open();try{const r=f.issue(j);assert.equal(j.finalize(r.sequence,r.head,r.previousWitness,r.issuedAt,'bad').reason,'TEMPORAL_CONFLICT');assert.equal(f.finish(j,r).state,'COMMITTED_EVIDENCE_ONLY');}finally{j.close();}});
test('witness cannot observe before issuance',t=>{const f=witnessed(t),j=f.open();try{const r=f.issue(j);assert.equal(j.pendingClaim(r.sequence,r.head,r.previousWitness,r.issuedAt-1).reason,'TEMPORAL_CONFLICT');}finally{j.close();}});
test('excessive observation delay denied',t=>{const f=witnessed(t),j=f.open();try{const r=f.issue(j);assert.equal(j.pendingClaim(r.sequence,r.head,r.previousWitness,r.issuedAt+300001).reason,'TEMPORAL_CONFLICT');}finally{j.close();}});
test('wrong witness head blocks finalization',t=>{const f=witnessed(t),j=f.open();try{const r=f.issue(j);assert.equal(j.finalize(r.sequence,r.head,c,r.issuedAt,'bad').reason,'ANCHOR_CONFLICT');}finally{j.close();}});
test('witness timestamp tampering detected',t=>{const f=witnessed(t),j=f.open();try{const r=f.issue(j),z=f.finish(j,r);const db=new DatabaseSync(f.registry);try{db.exec('UPDATE issuance_v16_contracts SET observed_at=observed_at+1');}finally{db.close();}assert.equal(j.inspect(z.sequence,z.head,z.witnessHead).state,'DENY');}finally{j.close();}});
test('witness cannot reuse seal identity',t=>{const f=witnessed(t);assert.throws(()=>openWitnessedAuthority(f.registry,f.cfg,f.pub,f.authorityPub,f.pin,f.s.pub,f.s.pin,f.s.pub,f.s.pin),/WITNESS_PIN_CONFLICT/);});
