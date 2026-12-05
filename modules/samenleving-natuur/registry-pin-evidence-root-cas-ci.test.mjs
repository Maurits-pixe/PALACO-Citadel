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
test('deterministic empty genesis and committed roots survive reopen',t=>{const f=fixture(t);let j=f.open();assert.equal(j.inspect().pair,f.g.pair);assert.equal(j.advance(JSON.stringify(f.req),f.proof).state,'COMMITTED_EVIDENCE_ONLY');j.close();j=f.open();try{const r=j.inspect();assert.equal(r.revision,1);assert.equal(r.record_root,f.req.recordRoot);assert.equal(r.index_root,f.req.indexRoot);assert.equal(r.authorization,'DENY');}finally{j.close();}});
test('stale second connection cannot replay',t=>{const f=fixture(t),j=f.open(),k=f.open();try{assert.equal(j.advance(JSON.stringify(f.req),f.proof).state,'COMMITTED_EVIDENCE_ONLY');assert.equal(k.advance(JSON.stringify(f.req),f.proof).reason,'STALE_PREDECESSOR');assert.equal(k.inspect().revision,1);}finally{k.close();j.close();}});
test('invalid paired proof leaves both roots unchanged',t=>{const f=fixture(t),j=f.open();try{assert.equal(j.advance(JSON.stringify({...f.req,indexRoot:c}),f.proof).state,'DENY');assert.equal(j.inspect().pair,f.g.pair);assert.equal(j.inspect().revision,0);}finally{j.close();}});
test('wrong genesis rejected',t=>{const f=fixture(t);assert.throws(()=>openEvidenceCas(f.path,JSON.stringify({...f.cfg,expectedGenesis:c})),/GENESIS_CONFLICT/);});
test('different journal identity cannot reopen existing register',t=>{const f=fixture(t);f.open().close();assert.throws(()=>openEvidenceCas(f.path,JSON.stringify({...f.cfg,journalId:c,expectedGenesis:emptyGenesis(c,f.cfg.issuerPin).pair})),/PERSISTED_ROOT_CONFLICT/);});
test('invalid proof transport does not advance revision',t=>{const f=fixture(t),j=f.open();try{assert.equal(j.advance(JSON.stringify(f.req),'bad').state,'DENY');assert.equal(j.inspect().revision,0);}finally{j.close();}});

function committed(t){const f=fixture(t),j=f.open();try{assert.equal(j.advance(JSON.stringify(f.req),f.proof).state,'COMMITTED_EVIDENCE_ONLY');}finally{j.close();}return f;}
function inspect(f){return inspectEvidenceHistory(f.path,JSON.stringify(f.cfg),1,f.req.pair);}
test('read-only evidence replay verifies committed transition',t=>{const f=committed(t);assert.equal(inspect(f).state,'VERIFIED_EVIDENCE_ONLY');assert.equal(inspect(f).authorization,'DENY');});
test('deleted evidence denied',t=>{const f=committed(t),db=new DatabaseSync(f.path);try{db.exec('DELETE FROM issuance_v10_evidence');}finally{db.close();}assert.equal(inspect(f).reason,'FINAL_STATE_CONFLICT');});
test('modified stored proof denied',t=>{const f=committed(t),db=new DatabaseSync(f.path);try{db.prepare('UPDATE issuance_v10_evidence SET proof=?').run('{}');}finally{db.close();}assert.equal(inspect(f).reason,'EVIDENCE_DIGEST_CONFLICT');});
test('failed evidence insertion rolls back both roots',t=>{const f=fixture(t),j=f.open(),db=new DatabaseSync(f.path);try{db.exec("CREATE TRIGGER reject_evidence BEFORE INSERT ON issuance_v10_evidence BEGIN SELECT RAISE(ABORT,'test failure'); END;");assert.equal(j.advance(JSON.stringify(f.req),f.proof).state,'DENY');assert.equal(j.inspect().revision,0);assert.equal(j.inspect().pair,f.g.pair);}finally{db.close();j.close();}});
test('externally expected revision rejects older state',t=>{const f=committed(t);assert.equal(inspectEvidenceHistory(f.path,JSON.stringify(f.cfg),0,f.g.pair).reason,'ROOT_EXPECTATION_CONFLICT');});
