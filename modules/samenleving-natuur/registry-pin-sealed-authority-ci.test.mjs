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

import {openSealedAuthority} from './registry-pin-sealed-authority-ci.mjs';
function authorityFixture(t){
 const f=populated(t),cfg=JSON.stringify(f.cfg),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=publicKey.export({type:'spki',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const digest=x=>createHash('sha256').update(x).digest('hex');
 const contract=(e,notBefore=Date.now()-1000,expiresAt=Date.now()+60000)=>JSON.stringify({notBefore,expiresAt,signature:sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-CHALLENGE-AUTHORITY-V13',pin,digest(cfg),digest(e),notBefore,expiresAt])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')});
 return {...f,cfg,pin,authorityPub:pub,contract,openAuthority:()=>openSealedAuthority(f.registry,cfg,f.pub,pub,pin)};
}

function sealed(t){
 const f=authorityFixture(t),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=publicKey.export({type:'spki',format:'pem'}),priv=privateKey.export({type:'pkcs8',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const open=()=>openSealedAuthority(f.registry,f.cfg,f.pub,f.authorityPub,f.pin,pub,pin);
 const e=JSON.stringify(f.exp),a=f.contract(e);
 return {...f,e,a,open,sealPriv:priv,sealPub:pub,sealPin:pin};
}
function issue(f,j){return j.issue(f.path,f.e,f.a,f.priv,f.sealPriv,0,j.genesis());}
test('sealed receipt persists and verifies against external anchor',t=>{const f=sealed(t);let j=f.open();const r=issue(f,j);assert.equal(r.state,'COMMITTED_EVIDENCE_ONLY');j.close();j=f.open();try{assert.equal(j.inspect(r.sequence,r.head).state,'VERIFIED_EVIDENCE_ONLY');assert.deepEqual(j.recover(f.e,f.a,r.sequence,r.head).receipt,r.receipt);assert.equal(j.recover(f.e,f.a,r.sequence,r.head).authorization,'DENY');}finally{j.close();}});
test('wrong predecessor anchor denied',t=>{const f=sealed(t),j=f.open();try{assert.equal(j.issue(f.path,f.e,f.a,f.priv,f.sealPriv,0,c).reason,'ANCHOR_CONFLICT');}finally{j.close();}});
test('modified local issuance time invalidates seal',t=>{const f=sealed(t),j=f.open();try{const r=issue(f,j);assert.equal(r.state,'COMMITTED_EVIDENCE_ONLY');const db=new DatabaseSync(f.registry);try{db.exec('UPDATE issuance_v15_contracts SET issued_at=issued_at+1');}finally{db.close();}assert.equal(j.inspect(r.sequence,r.head).reason,'CHAIN_CONFLICT');}finally{j.close();}});
test('deleted suffix rejected by retained external anchor',t=>{const f=sealed(t),j=f.open();try{const r=issue(f,j);assert.equal(r.state,'COMMITTED_EVIDENCE_ONLY');const db=new DatabaseSync(f.registry);try{db.exec('DELETE FROM issuance_v15_contracts');}finally{db.close();}assert.equal(j.inspect(r.sequence,r.head).reason,'ANCHOR_CONFLICT');}finally{j.close();}});
test('seal key must differ from attestor',t=>{const f=sealed(t);assert.throws(()=>openSealedAuthority(f.registry,f.cfg,f.pub,f.authorityPub,f.pin,f.pub,f.exp.attestorPin),/SEAL_PIN_CONFLICT/);});
test('second valid challenge extends chain',t=>{const f=sealed(t),j=f.open();try{const r=issue(f,j);assert.equal(r.state,'COMMITTED_EVIDENCE_ONLY');const e=JSON.stringify({...f.exp,challenge:c}),a=f.contract(e);const next=j.issue(f.path,e,a,f.priv,f.sealPriv,r.sequence,r.head);assert.equal(next.state,'COMMITTED_EVIDENCE_ONLY');assert.equal(next.sequence,2);assert.equal(j.inspect(2,next.head).state,'VERIFIED_EVIDENCE_ONLY');assert.equal(j.inspect(1,r.head).reason,'ANCHOR_CONFLICT');}finally{j.close();}});
