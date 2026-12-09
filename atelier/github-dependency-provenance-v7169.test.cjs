'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {BASELINE,sha,digest,buildManifest,installGuard,validateClosure,envelopeFor,verifyWitness}=require('./github-dependency-provenance-v7169.cjs');
const manifest=()=>buildManifest(process.env.PALACO_PROVENANCE_BASELINE);
const required=['github-execution-worker-v7168.cjs','github-context-worker-v7167.cjs','github-receipt-witness-history-checkpoint-publication-receipts.cjs'];
function closure(m){const loaded=m.rows.filter(r=>required.includes(r.name));return {baseline:BASELINE,manifest_sha256:m.manifest_sha256,loaded,loaded_sha256:digest('loaded',loaded)};}
test('v7.169 pinned baseline manifest contains all 189 allowed sources and excludes 123 test files',()=>{
 const {execFileSync}=require('node:child_process');
 const files=execFileSync('git',['-C',process.env.PALACO_PROVENANCE_BASELINE,'ls-tree','--name-only','-z',BASELINE+':atelier'],{encoding:'utf8'}).split('\0').filter(n=>n.endsWith('.cjs'));
 const allowed=files.filter(n=>/^[A-Za-z0-9_-]+\.cjs$/.test(n)).sort();
 const excluded=files.filter(n=>!allowed.includes(n));
 const m=manifest();assert.equal(files.length,312);assert.equal(excluded.length,123);assert.ok(excluded.every(n=>n.endsWith('.test.cjs')));
 assert.equal(allowed.length,189);assert.deepEqual(m.rows.map(r=>r.name),allowed);assert.deepEqual(m,manifest());
});
test('v7.169 validates required loaded rows against pinned baseline and parent bytes',()=>{const m=manifest();assert.equal(validateClosure(closure(m),m),3);});
test('v7.169 rejects missing required module or unknown manifest',()=>{const m=manifest(),c=closure(m);c.loaded.pop();c.loaded_sha256=digest('loaded',c.loaded);assert.throws(()=>validateClosure(c,m),/Missing required/);assert.throws(()=>validateClosure({...closure(m),manifest_sha256:'a'.repeat(64)},m));});
test('v7.169 rejects duplicate or reordered source measurements',()=>{const m=manifest(),c=closure(m);c.loaded.reverse();assert.throws(()=>validateClosure(c,m),/Unordered/);});
test('v7.169 rejects changed digest and loaded closure hash',()=>{const m=manifest(),c=closure(m);assert.throws(()=>validateClosure({...c,loaded_sha256:'b'.repeat(64)},m));const d={...c,loaded:c.loaded.map(r=>({...r,sha256:'c'.repeat(64)}))};assert.throws(()=>validateClosure(d,m),/Unknown dependency/);});
test('v7.169 guarded loader compiles exact bytes and rejects unpinned and modified modules',()=>{
 const d=fs.mkdtempSync(path.join(os.tmpdir(),'citadel-7169-'));try{
  const a=path.join(d,'a.cjs'),b=path.join(d,'b.cjs'),c=path.join(d,'c.cjs'),bytes=Buffer.from('module.exports=42;');
  fs.writeFileSync(a,bytes);fs.writeFileSync(b,'module.exports=43;');fs.writeFileSync(c,'module.exports=44;');
  const rows=[{name:'a.cjs',git_blob:'a'.repeat(40),sha256:sha(bytes),bytes:bytes.length},{name:'c.cjs',git_blob:'b'.repeat(40),sha256:sha(bytes),bytes:bytes.length}];
  const g=installGuard({rows,manifest_sha256:'d'.repeat(64)},d);
  try{assert.equal(require(a),42);assert.equal(g.report().loaded.length,1);assert.throws(()=>require(b),/Unpinned/);assert.throws(()=>require(c),/SHA-256 mismatch/);}
  finally{g.restore();delete require.cache[a];}
 }finally{fs.rmSync(d,{recursive:true,force:true});}
});
test('v7.169 envelope changes with receipt or dependency closure',()=>{const a=envelopeFor({n:1},{n:2});assert.notEqual(a.evidence_sha256,envelopeFor({n:2},{n:2}).evidence_sha256);assert.notEqual(a.evidence_sha256,envelopeFor({n:1},{n:3}).evidence_sha256);});
function witness(e){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {publicKeyPem:publicKey.export({format:'pem',type:'spki'}),spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),signature:crypto.sign(null,Buffer.from('PALACO-CITADEL-EXTERNAL-EXECUTION-WITNESS-V7169\0'+e.evidence_sha256),privateKey).toString('base64url')};}
test('v7.169 external witness verification requires exact evidence and separate pin',()=>{const e=envelopeFor({n:1},{n:2}),w=witness(e),r=verifyWitness(e,w);assert.equal(r.signature_verified,true);assert.equal(r.execution_truth_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.169 rejects wrong witness pin and altered evidence',()=>{const e=envelopeFor({n:1},{n:2}),w=witness(e);assert.throws(()=>verifyWitness(e,{...w,spki_sha256:'0'.repeat(64)}));assert.throws(()=>verifyWitness(envelopeFor({n:2},{n:2}),w));});
