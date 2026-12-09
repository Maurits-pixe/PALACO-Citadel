'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {PINS,GENESIS,measure,challengeFor,receiptFor,verifyReceipt,createLedger}=require('./github-execution-evidence-v7168.cjs');
const {accept}=require('./github-execution-observer-v7168.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const frame={sha256:'a'.repeat(64),input_sha256:'b'.repeat(64)},out='c'.repeat(64),source='d'.repeat(64);
const nonce=i=>i.toString(16).padStart(64,'0');
function result(c){return {schema:'palaco.citadel.cross-process-mutation/1',frame_sha256:c.frame_sha256,input_sha256:c.input_sha256,output_sha256:c.output_sha256,outcomes:PROBES.map(p=>({name:p.name,outcome:'EXPECTED_REJECTION'})),restored:true,all_expected:true,authorization:'DENY',release_approved:false};}
function setup(){const l=createLedger(),c=l.challenge(frame,out,source,nonce(1));return {l,c,r:receiptFor(c,result(c))};}
test('v7.168 exact pinned eight source files measured',()=>{const a=measure(),b=measure();assert.deepEqual(a,b);assert.equal(a.count,8);assert.match(a.source_sha256,/^[a-f0-9]{64}$/);});
test('v7.168 refuses changed source bytes',()=>{
 const d=fs.mkdtempSync(path.join(os.tmpdir(),'citadel-7168-'));try{for(const n of Object.keys(PINS))fs.copyFileSync(path.join(__dirname,n),path.join(d,n));
  assert.deepEqual(measure(d),measure());fs.appendFileSync(path.join(d,Object.keys(PINS)[0]),'\n');assert.throws(()=>measure(d),/pin mismatch/);
 }finally{fs.rmSync(d,{recursive:true,force:true});}
});
test('v7.168 receipt binds original frame and all five outcomes',()=>{const {c,r}=setup();assert.equal(verifyReceipt(r,c),r.receipt_sha256);assert.throws(()=>receiptFor(c,{...result(c),restored:false}));});
test('v7.168 rejects altered report digest',()=>{const {c,r}=setup();assert.throws(()=>verifyReceipt({...r,receipt_sha256:'0'.repeat(64)},c));});
test('v7.168 rejects mismatched challenge nonce and source',()=>{const {c,r}=setup();assert.throws(()=>verifyReceipt(r,{...c,nonce:nonce(2)}));assert.throws(()=>verifyReceipt(r,{...c,source_sha256:'f'.repeat(64)}));});
test('v7.168 rejects altered frame, input and original output',()=>{const {c}=setup();for(const k of ['frame_sha256','input_sha256','output_sha256'])assert.throws(()=>receiptFor(c,{...result(c),[k]:'0'.repeat(64)}));});
test('v7.168 ledger links exactly four successive receipts',()=>{
 const l=createLedger();let prev=GENESIS;for(let i=1;i<=4;i++){const c=l.challenge(frame,out,source,nonce(i));assert.equal(c.previous_sha256,prev);prev=l.append(receiptFor(c,result(c)),c);}
 assert.equal(l.report().head_sha256,prev);assert.equal(l.report().count,4);assert.throws(()=>l.challenge(frame,out,source,nonce(5)),/budget/);
});
test('v7.168 rejects replayed nonce and predecessor',()=>{const {l,c,r}=setup();l.append(r,c);assert.throws(()=>l.append(r,c),/reused nonce/);const next=l.challenge(frame,out,source,nonce(2)),bad={...next,previous_sha256:GENESIS};assert.throws(()=>l.append(receiptFor(bad,result(bad)),bad),/predecessor/);});
test('v7.168 rejects wrong sequence without advancing',()=>{const {l,c}=setup(),bad={...c,sequence:2};assert.throws(()=>l.append(receiptFor(bad,result(bad)),bad),/sequence/);assert.equal(l.report().count,0);});
test('v7.168 rejects worker timeout, malformed output and nonzero exit',()=>{const {l,c,r}=setup(),good={status:0,stdout:JSON.stringify(r),stderr:''};for(const patch of [{error:{code:'ETIMEDOUT'}},{status:1},{stderr:'noise'},{stdout:'{}'}])assert.throws(()=>accept({...good,...patch},l,c));assert.equal(l.report().count,0);assert.deepEqual(accept(good,l,c),r.result);});
test('v7.168 rejects authority changes and malformed challenge',()=>{const {c}=setup();assert.throws(()=>receiptFor({...c,authorization:'GO'},result(c)));assert.throws(()=>challengeFor({...c,nonce:'bad'}));});
test('v7.168 report explicitly denies independent execution, full source closure and durable rollback protection',()=>{const r=createLedger().report();assert.equal(r.independent_execution_authority_verified,false);assert.equal(r.complete_dependency_graph_verified,false);assert.equal(r.durable_anti_rollback_verified,false);assert.equal(r.release_approved,false);});
