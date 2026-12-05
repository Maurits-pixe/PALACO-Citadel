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

import {openQuarantinedAuthority} from './registry-pin-quarantined-authority-ci.mjs';
function authorityFixture(t){
 const f=populated(t),cfg=JSON.stringify(f.cfg),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=publicKey.export({type:'spki',format:'pem'}),pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const digest=x=>createHash('sha256').update(x).digest('hex');
 const contract=(e,notBefore=Date.now()-1000,expiresAt=Date.now()+60000)=>JSON.stringify({notBefore,expiresAt,signature:sign('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-CHALLENGE-AUTHORITY-V13',pin,digest(cfg),digest(e),notBefore,expiresAt])),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')});
 return {...f,cfg,pin,authorityPub:pub,contract,openAuthority:()=>openQuarantinedAuthority(f.registry,cfg,f.pub,pub,pin)};
}


function witnessed(t){
 const f=authorityFixture(t);
 function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pub:publicKey.export({type:'spki',format:'pem'}),priv:privateKey,pin:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};}
 const s=keys(),w=keys(),e=JSON.stringify(f.exp),a=f.contract(e);
 const open=()=>openQuarantinedAuthority(f.registry,f.cfg,f.pub,f.authorityPub,f.pin,s.pub,s.pin,w.pub,w.pin);
 function issue(j){return j.issue(f.path,e,a,f.priv,s.priv.export({type:'pkcs8',format:'pem'}),0,j.genesis(),j.genesis());}
 function signature(payload){return sign('sha256',Buffer.from(JSON.stringify(payload)),{key:w.priv,dsaEncoding:'ieee-p1363'}).toString('base64url');}
 function finish(j,r){const p=j.pendingClaim(r.sequence,r.head,r.previousWitness,r.issuedAt);assert.equal(p.state,'PENDING_EVIDENCE_ONLY');return j.finalize(r.sequence,r.head,r.previousWitness,r.issuedAt,signature(p.payload));}
 return {...f,s,w,e,a,open,issue,signature,finish};
}

function claims(f,j){const r=f.issue(j);assert.equal(r.state,'PENDING_WITNESS');const p=j.pendingClaim(r.sequence,r.head,r.previousWitness,r.issuedAt).payload;const q=[...p];q[6]++;return {r,a:JSON.stringify({payload:p,signature:f.signature(p)}),b:JSON.stringify({payload:q,signature:f.signature(q)})};}
test('authenticated conflict persists across reopen and blocks finalization',t=>{const f=witnessed(t);let j=f.open();const {r,a,b}=claims(f,j);assert.equal(j.reportConflict(a,b).state,'QUARANTINED');j.close();j=f.open();try{assert.equal(j.inspectIncident().state,'QUARANTINED');assert.equal(j.finalize(r.sequence,r.head,r.previousWitness,r.issuedAt,'bad').reason,'QUARANTINED');assert.equal(j.inspect(r.sequence,r.head,r.previousWitness).reason,'QUARANTINED');assert.equal(f.issue(j).reason,'QUARANTINED');}finally{j.close();}});
test('invalid signature cannot trigger quarantine',t=>{const f=witnessed(t),j=f.open();try{const {r,a,b}=claims(f,j);assert.equal(j.reportConflict(a,JSON.stringify({...JSON.parse(b),signature:'bad'})).reason,'NO_AUTHENTICATED_CONFLICT');assert.equal(f.finish(j,r).state,'COMMITTED_EVIDENCE_ONLY');}finally{j.close();}});
test('same statement signed twice is not equivocation',t=>{const f=witnessed(t),j=f.open();try{const {a}=claims(f,j),p=JSON.parse(a).payload;assert.equal(j.reportConflict(a,JSON.stringify({payload:p,signature:f.signature(p)})).reason,'NO_AUTHENTICATED_CONFLICT');}finally{j.close();}});
test('different sequences are not equivocation',t=>{const f=witnessed(t),j=f.open();try{const {a}=claims(f,j),p=JSON.parse(a).payload;p[3]++;assert.equal(j.reportConflict(a,JSON.stringify({payload:p,signature:f.signature(p)})).reason,'NO_AUTHENTICATED_CONFLICT');}finally{j.close();}});
test('damaged incident evidence preserves quarantine',t=>{const f=witnessed(t),j=f.open();try{const {r,a,b}=claims(f,j);assert.equal(j.reportConflict(a,b).state,'QUARANTINED');const db=new DatabaseSync(f.registry);try{db.exec("UPDATE issuance_v17_incidents SET evidence='[]'");}finally{db.close();}assert.equal(j.inspectIncident().reason,'INCIDENT_INTEGRITY_CONFLICT');assert.equal(j.inspect(r.sequence,r.head,r.previousWitness).reason,'QUARANTINED');}finally{j.close();}});
