'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs');
const {TARGET,SITES,createTestKeys,transform}=require('./github-deterministic-fixture-v7160.cjs');
const {createTranscript}=require('./github-deterministic-transcript-v7160.cjs');
const {compare,extract}=require('./github-deterministic-sandbox-v7160.cjs');
const der=k=>k.publicKey.export({format:'der',type:'spki'});
test('v7.160 independent test factories reproduce key order and valid deterministic signatures',()=>{
 const a=createTestKeys(),b=createTestKeys(),m=Buffer.from('test only');let prev=null;
 for(let i=0;i<5;i++){const x=a(),y=b();assert.deepEqual(der(x),der(y));assert.notDeepEqual(der(x),prev);prev=der(x);
 const s=crypto.sign(null,m,x.privateKey);assert.deepEqual(s,crypto.sign(null,m,y.privateKey));assert.ok(crypto.verify(null,m,y.publicKey,s));}
});
test('v7.160 transforms only exact pinned source and all 39 key sites',()=>{
 const source=fs.readFileSync(TARGET,'utf8'),changed=transform(source);
 assert.equal((changed.match(/__palacoPublicTestKeys160\(\)/g)||[]).length,SITES);
 assert.throws(()=>transform(source+'\n'),/blob changed/);
});
test('v7.160 transcript binds exact tuple bytes and original outcome',()=>{
 const a=createTranscript(),b=createTranscript(),c=createTranscript(),key=Buffer.from('key'),msg=Buffer.from('msg'),sig=Buffer.from('sig');
 a.add(key,msg,sig,true);b.add(key,msg,sig,true);c.add(key,msg,sig,false);
 assert.deepEqual(a.report(),b.report());assert.notEqual(a.report().sha256,c.report().sha256);
});
test('v7.160 transcript binds tuple boundaries and ordering',()=>{
 const a=createTranscript(),b=createTranscript(),c=createTranscript();
 a.add(Buffer.from('a'),Buffer.from('bc'),Buffer.from('d'),true);
 b.add(Buffer.from('ab'),Buffer.from('c'),Buffer.from('d'),true);
 c.add(Buffer.from('a'),Buffer.from('bc'),Buffer.from('d'),true);c.add(Buffer.from('a'),Buffer.from('bc'),Buffer.from('d'),true);
 assert.notEqual(a.report().sha256,b.report().sha256);assert.notEqual(a.report().sha256,c.report().sha256);
});
function arm(){return {complete:true,names:['case'],elapsed_ns:100,transcript:{calls:1,bytes:20,unsupported:0,overflow:false,sha256:'a'.repeat(64),authorization:'DENY',release_approved:false}};}
test('v7.160 complete equal transcript permits diagnostic comparison only',()=>{
 const r=compare(arm(),arm());assert.equal(r.matching_complete_eligible_primitive_transcript,true);assert.equal(r.elapsed_ratio,1);
 assert.equal(r.all_fixture_bytes_verified,false);assert.equal(r.optimization_approved,false);
});
test('v7.160 rejects different digest despite identical test outcomes',()=>{
 const a=arm(),b=arm();b.transcript.sha256='b'.repeat(64);assert.equal(compare(a,b).elapsed_ratio,null);
});
test('v7.160 rejects unsupported calls, overflow and missing final transcript',()=>{
 for(const patch of [{unsupported:1},{overflow:true},{calls:0},{bytes:21}]){
  const a=arm(),b=arm();Object.assign(b.transcript,patch);assert.equal(compare(a,b).elapsed_ratio,null);
 }
 const b=arm();b.transcript=null;assert.equal(compare(arm(),b).elapsed_ratio,null);
});
test('v7.160 rejects incomplete run even with matching transcript',()=>{
 const b=arm();b.complete=false;b.reason='ETIMEDOUT';assert.equal(compare(arm(),b).elapsed_ratio,null);
});
test('v7.160 rejects repeated or malformed final records',()=>{
 const l='[fixture-final-v7160] '+JSON.stringify(arm().transcript);
 assert.deepEqual(extract(l),arm().transcript);assert.equal(extract(l+'\n'+l),null);assert.equal(extract('[fixture-final-v7160] {'),null);
});
