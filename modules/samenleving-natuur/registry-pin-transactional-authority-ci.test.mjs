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

import {openTransactionalAuthority} from './registry-pin-transactional-authority-ci.mjs';
function authorityFixture(t){
 const f=populated(t),cfg=JSON.stringify(f.cfg),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=publicKey.export({type:'spki',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const digest=x=>createHash('sha256').update(x).digest('hex');
 const contract=(e,notBefore=Date.now()-1000,expiresAt=Date.now()+60000)=>JSON.stringify({notBefore,expiresAt,signature:sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-CHALLENGE-AUTHORITY-V13',pin,digest(cfg),digest(e),notBefore,expiresAt])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')});
 return {...f,cfg,pin,authorityPub:pub,contract,openAuthority:()=>openTransactionalAuthority(f.registry,cfg,f.pub,pub,pin)};
}
test('authorized populated issuance and durable recovery',t=>{const f=authorityFixture(t),e=JSON.stringify(f.exp),a=f.contract(e);let j=f.openAuthority();const r=j.issue(f.path,e,a,f.priv);assert.equal(r.state,'COMMITTED_EVIDENCE_ONLY');j.close();j=f.openAuthority();try{assert.equal(j.issue(f.path,e,a,f.priv).reason,'CHALLENGE_CONSUMED');assert.deepEqual(j.recover(e,a).receipt,r.receipt);}finally{j.close();}});
test('expired challenge denied before consumption',t=>{const f=authorityFixture(t),e=JSON.stringify(f.exp),j=f.openAuthority();try{assert.equal(j.issue(f.path,e,f.contract(e,Date.now()-60000,Date.now()-1000),f.priv).reason,'CHALLENGE_OUTSIDE_WINDOW');assert.equal(j.issue(f.path,e,f.contract(e),f.priv).state,'COMMITTED_EVIDENCE_ONLY');}finally{j.close();}});
test('future challenge denied',t=>{const f=authorityFixture(t),e=JSON.stringify(f.exp),j=f.openAuthority();try{assert.equal(j.issue(f.path,e,f.contract(e,Date.now()+60000,Date.now()+120000),f.priv).reason,'CHALLENGE_OUTSIDE_WINDOW');}finally{j.close();}});
test('context substitution denied',t=>{const f=authorityFixture(t),e=JSON.stringify(f.exp),j=f.openAuthority();try{assert.equal(j.issue(f.path,JSON.stringify({...f.exp,challenge:c}),f.contract(e),f.priv).reason,'INVALID_SIGNATURE');}finally{j.close();}});
test('forged signature denied for issuance and recovery',t=>{const f=authorityFixture(t),e=JSON.stringify(f.exp),j=f.openAuthority(),a=JSON.stringify({...JSON.parse(f.contract(e)),signature:'bad'});try{assert.equal(j.issue(f.path,e,a,f.priv).reason,'INVALID_SIGNATURE');assert.equal(j.recover(e,a).reason,'INVALID_SIGNATURE');}finally{j.close();}});
test('authority cannot reuse attestor key',t=>{const f=authorityFixture(t);assert.throws(()=>openTransactionalAuthority(f.registry,f.cfg,f.pub,f.pub,f.exp.attestorPin),/AUTHORITY_PIN_CONFLICT/);});
test('incorrect authority pin rejected',t=>{const f=authorityFixture(t);assert.throws(()=>openTransactionalAuthority(f.registry,f.cfg,f.pub,f.authorityPub,c),/AUTHORITY_PIN_CONFLICT/);});
test('excessive validity window denied',t=>{const f=authorityFixture(t),e=JSON.stringify(f.exp),j=f.openAuthority();try{assert.equal(j.issue(f.path,e,f.contract(e,Date.now()-1000,Date.now()+400000),f.priv).reason,'INVALID_CONTRACT');}finally{j.close();}});

test('persistent identity rejects replacement authority',t=>{const f=authorityFixture(t);f.openAuthority().close();const {publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});const pub=publicKey.export({type:'spki',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');assert.throws(()=>openTransactionalAuthority(f.registry,f.cfg,f.pub,pub,pin),/PERSISTED_AUTHORITY_CONFLICT/);});
test('stored contract substitution blocks recovery',t=>{const f=authorityFixture(t),j=f.openAuthority(),e=JSON.stringify(f.exp),a=f.contract(e);try{assert.equal(j.issue(f.path,e,a,f.priv).state,'COMMITTED_EVIDENCE_ONLY');const db=new DatabaseSync(f.registry);try{db.exec("UPDATE issuance_v14_contracts SET contract='{}'");}finally{db.close();}assert.equal(j.recover(e,a).reason,'STORED_CONTRACT_CONFLICT');}finally{j.close();}});
test('different valid contract cannot recover original receipt',t=>{const f=authorityFixture(t),j=f.openAuthority(),e=JSON.stringify(f.exp),a=f.contract(e);try{assert.equal(j.issue(f.path,e,a,f.priv).state,'COMMITTED_EVIDENCE_ONLY');assert.equal(j.recover(e,f.contract(e,Date.now()-2000,Date.now()+50000)).reason,'STORED_CONTRACT_CONFLICT');}finally{j.close();}});
