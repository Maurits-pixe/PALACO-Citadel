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
test('populated history attestation persists and exact receipt recovers after reopen',t=>{const f=populated(t),e=JSON.stringify(f.exp);let j=f.openRegistry();const issued=j.issue(f.path,e,f.priv);assert.equal(issued.state,'COMMITTED_EVIDENCE_ONLY');j.close();j=f.openRegistry();try{assert.equal(j.issue(f.path,e,f.priv).reason,'CHALLENGE_CONSUMED');assert.deepEqual(j.recover(e).receipt,issued.receipt);assert.equal(j.recover(e).authorization,'DENY');}finally{j.close();}});
test('changed context cannot recover consumed challenge',t=>{const f=populated(t),j=f.openRegistry();try{assert.equal(j.issue(f.path,JSON.stringify(f.exp),f.priv).state,'COMMITTED_EVIDENCE_ONLY');assert.equal(j.recover(JSON.stringify({...f.exp,evidenceHead:c})).reason,'CHALLENGE_CONFLICT');}finally{j.close();}});
test('bad readback does not consume challenge',t=>{const f=populated(t),j=f.openRegistry();try{assert.equal(j.issue(f.path,JSON.stringify({...f.exp,evidenceHead:c}),f.priv).state,'DENY');assert.equal(j.issue(f.path,JSON.stringify(f.exp),f.priv).state,'COMMITTED_EVIDENCE_ONLY');}finally{j.close();}});
test('unknown challenge cannot recover',t=>{const f=populated(t),j=f.openRegistry();try{assert.equal(j.recover(JSON.stringify(f.exp)).reason,'UNKNOWN_CHALLENGE');}finally{j.close();}});
test('two connections reject duplicate issuance',t=>{const f=populated(t),j=f.openRegistry(),k=f.openRegistry(),e=JSON.stringify(f.exp);try{assert.equal(j.issue(f.path,e,f.priv).state,'COMMITTED_EVIDENCE_ONLY');assert.equal(k.issue(f.path,e,f.priv).reason,'CHALLENGE_CONSUMED');}finally{k.close();j.close();}});
test('tampered receipt cannot recover',t=>{const f=populated(t),j=f.openRegistry(),e=JSON.stringify(f.exp);try{assert.equal(j.issue(f.path,e,f.priv).state,'COMMITTED_EVIDENCE_ONLY');const db=new DatabaseSync(f.registry);try{db.exec("UPDATE issuance_v12_challenges SET receipt='{}'");}finally{db.close();}assert.equal(j.recover(e).reason,'CHALLENGE_CONFLICT');}finally{j.close();}});
test('failed receipt insert rolls back consumption',t=>{const f=populated(t),j=f.openRegistry(),e=JSON.stringify(f.exp),db=new DatabaseSync(f.registry);try{db.exec("CREATE TRIGGER reject_receipt BEFORE INSERT ON issuance_v12_challenges BEGIN SELECT RAISE(ABORT,'test failure'); END;");assert.equal(j.issue(f.path,e,f.priv).state,'DENY');assert.equal(j.recover(e).reason,'UNKNOWN_CHALLENGE');db.exec('DROP TRIGGER reject_receipt');assert.equal(j.issue(f.path,e,f.priv).state,'COMMITTED_EVIDENCE_ONLY');}finally{db.close();j.close();}});
test('genesis-only request refused',t=>{const f=populated(t),j=f.openRegistry();try{assert.equal(j.issue(f.path,JSON.stringify({...f.exp,revision:0}),f.priv).state,'DENY');}finally{j.close();}});
