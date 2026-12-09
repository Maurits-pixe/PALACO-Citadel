'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {anchorDue,extract,comparePrefixes,validate,MAX_ANCHORS}=require('./github-progressive-prefix-v7161.cjs');
function row(calls,patch={}){return {calls,bytes:calls*1024,unsupported:0,overflow:false,sha256:'a'.repeat(64),elapsed_ns:calls*1000,authorization:'DENY',release_approved:false,...patch};}
function rows(){return [row(1024),row(4096),row(8192)];}
test('v7.161 scheduled anchors preserve original milestones and extend at 4096 calls',()=>{
 assert.ok(anchorDue(1024)&&anchorDue(4096)&&anchorDue(8192));assert.equal(anchorDue(2048),false);assert.equal(anchorDue(1003520),false);
});
test('v7.161 matching common prefix retains diagnostic-only authority',()=>{
 const r=comparePrefixes(rows(),rows().slice(0,2));assert.equal(r.matching_prefix_calls,4096);assert.equal(r.native_last_calls,8192);
 assert.equal(r.all_common_anchors_match,true);assert.equal(r.full_history_verified,false);assert.equal(r.authorization,'DENY');
});
test('v7.161 first divergent digest blocks later matching claims',()=>{
 const b=rows();b[1].sha256='b'.repeat(64);const r=comparePrefixes(rows(),b);
 assert.equal(r.first_mismatching_anchor,4096);assert.equal(r.matching_prefix_calls,1024);assert.equal(r.all_common_anchors_match,false);
});
test('v7.161 mismatching byte counts reject equal digest claim',()=>{
 const b=rows();b[1].bytes++;assert.equal(comparePrefixes(rows(),b).first_mismatching_anchor,4096);
});
test('v7.161 no common anchor is not a pass',()=>assert.equal(comparePrefixes([],rows()).all_common_anchors_match,false));
test('v7.161 rejects missing initial or intermediate anchor',()=>{
 assert.throws(()=>validate([row(4096)]),/Missing/);assert.throws(()=>validate([row(1024),row(8192)]),/Missing/);
});
test('v7.161 rejects duplicates and reordering',()=>{
 assert.throws(()=>validate([row(1024),row(1024)]),/Missing/);assert.throws(()=>validate(rows().reverse()),/Missing/);
});
test('v7.161 rejects unsupported calls and overflow',()=>{
 assert.throws(()=>validate([row(1024,{unsupported:1})]),/Incomplete/);
 assert.throws(()=>validate([row(1024,{overflow:true})]),/Incomplete/);
});
test('v7.161 rejects invalid timing or injected authorization',()=>{
 assert.throws(()=>validate([row(1024,{elapsed_ns:0})]),/timing/);
 assert.throws(()=>validate([row(1024,{authorization:'GO'})]));
});
test('v7.161 extracts only exact prefix records and fails malformed JSON',()=>{
 const line='[fixture-prefix-v7161] '+JSON.stringify(row(1024));assert.deepEqual(extract('other\n'+line),[row(1024)]);
 assert.throws(()=>extract('[fixture-prefix-v7161] {'));
});
test('v7.161 rejects excessive record count and unknown fields',()=>{
 assert.throws(()=>validate(Array(MAX_ANCHORS+1).fill(row(1024))),/Bounded/);
 assert.throws(()=>validate([row(1024,{extra:true})]),/Unexpected/);
});
