'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {parseTap,classify,compare,TIMEOUT_MS}=require('./github-historical-sandbox-v7159.cjs');
const valid='TAP version 13\nok 1 - first\nok 2 - second\n1..2\n# tests 2\n# pass 2\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n';
const ok=()=>classify({status:0,stdout:valid},100);
test('v7.159 accepts complete contiguous successful TAP',()=>assert.deepEqual(parseTap(valid),['first','second']));
test('v7.159 rejects truncated plan',()=>assert.throws(()=>parseTap(valid.replace('1..2','')),/Incomplete/));
test('v7.159 rejects failure and skip',()=>{
 assert.throws(()=>parseTap(valid.replace('ok 2','not ok 2')),/Failed/);
 assert.throws(()=>parseTap(valid.replace('second','second # SKIP')),/Failed/);
});
test('v7.159 rejects nonzero exit despite apparent successful TAP',()=>assert.equal(classify({status:1,stdout:valid},100).complete,false));
test('v7.159 rejects timeout even with apparent successful TAP',()=>assert.equal(classify({error:{code:'ETIMEDOUT'},stdout:valid},100).reason,'ETIMEDOUT'));
test('v7.159 rejects changed names and order',()=>{
 const a=ok(),b=ok();b.names.reverse();assert.equal(compare(a,b).matching_complete_test_outcomes,false);
});
test('v7.159 compares complete results without claiming identical fixture bytes or release',()=>{
 const r=compare(ok(),{...ok(),elapsed_ns:50});assert.equal(r.matching_complete_test_outcomes,true);
 assert.equal(r.elapsed_ratio,2);assert.equal(r.same_fixture_bytes_verified,false);
 assert.equal(r.optimization_approved,false);assert.equal(r.authorization,'DENY');
});
test('v7.159 incomplete run yields no speedup ratio',()=>{
 const r=compare(ok(),classify({error:{code:'ETIMEDOUT'}},120000000000));
 assert.equal(r.matching_complete_test_outcomes,false);assert.equal(r.elapsed_ratio,null);assert.equal(TIMEOUT_MS,120000);
});
test('v7.159 rejects missing summary and repeated summary',()=>{
 assert.throws(()=>parseTap(valid.replace('# todo 0','')),/Incomplete TAP success/);
 assert.throws(()=>parseTap(valid+'# pass 2\n'),/Repeated TAP summary/);
});
