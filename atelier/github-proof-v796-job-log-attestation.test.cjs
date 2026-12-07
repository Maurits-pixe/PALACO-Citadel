'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {verifyJobLog,extractExecution,fetchVerifiedJobLog}=require('./github-proof-v796-job-log-attestation.cjs');
const labels=['original signed fixture holds','rejects forged witness'];
const spec=[
 '2026-12-07T06:00:00.0000000Z ✔ original signed fixture holds (9.1ms)',
 '2026-12-07T06:00:00.0100000Z ✔ rejects forged witness (8.2ms)',
 '2026-12-07T06:00:00.0200000Z ℹ tests 2',
 '2026-12-07T06:00:00.0300000Z ℹ pass 2',
 '2026-12-07T06:00:00.0400000Z ℹ fail 0',
 '2026-12-07T06:00:00.0500000Z ℹ skipped 0'
].join('\n');
test('v7.96 positive original spec log confirms exact two scoped tests',()=>{
 assert.equal(verifyJobLog(spec,labels).verified_executions,2);
});
test('v7.96 reject missing execution despite success-looking footer',()=>{
 assert.throws(()=>verifyJobLog(spec.replace('✔ rejects forged witness','SKIPPED rejects forged witness'),labels),/Executed original test names/);
});
test('v7.96 reject duplicated test line and reordered tests',()=>{
 assert.throws(()=>verifyJobLog(spec.replace('ℹ tests 2','✔ rejects forged witness (8.2ms)\nℹ tests 2'),labels),/Executed original test names/);
 assert.throws(()=>verifyJobLog(spec,[...labels].reverse()),/Executed original test names/);
});
test('v7.96 reject mismatched TAP or spec counts and nonzero fail',()=>{
 assert.throws(()=>verifyJobLog(spec.replace('ℹ pass 2','ℹ pass 1'),labels),/Actual test execution counts/);
 assert.throws(()=>verifyJobLog(spec.replace('ℹ fail 0','ℹ fail 1'),labels),/Actual test execution counts/);
});
test('v7.96 accept exact TAP original test evidence',()=>{
 const tap=['2026-12-07T06:00:00.000Z ok 1 - '+labels[0],
 '2026-12-07T06:00:00.001Z ok 2 - '+labels[1],
 ...['tests 2','pass 2','fail 0','skipped 0'].map(x=>'2026-12-07T06:00:00.002Z # '+x)].join('\n');
 assert.equal(verifyJobLog(tap,labels).verified_executions,2);
});
test('v7.96 reject empty, oversize and unsupported partial logs',()=>{
 assert.throws(()=>extractExecution(''),/Log absent/);
 assert.throws(()=>extractExecution('x'.repeat(2*1024*1024+1)),/byte limit/);
 assert.throws(()=>verifyJobLog('log content',labels),/Executed original test names/);
});
test('v7.96 reject unreadable HTTP log even when check claims success',async()=>{
 await assert.rejects(fetchVerifiedJobLog({repo:'Maurits-pixe/PALACO-Citadel',jobId:42,token:'unit-test-token',
  request:async()=>({ok:false,status:404})}),/unavailable/);
});
test('v7.96 bounded HTTP response and job ID guard',async()=>{
 await assert.rejects(fetchVerifiedJobLog({repo:'Maurits-pixe/PALACO-Citadel',jobId:42,token:'unit-test-token',
  request:async()=>({ok:true,headers:{get:()=>String(3*1024*1024)}})}),/bounded size/);
 await assert.rejects(fetchVerifiedJobLog({repo:'Maurits-pixe/PALACO-Citadel',jobId:0,token:'unit-test-token'}),/job ID/);
});
