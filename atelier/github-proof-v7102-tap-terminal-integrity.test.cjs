'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {validate}=require('./github-proof-v7100-unpartitioned-gate.cjs');
const source=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const labels=[...source.matchAll(/test\('([^']+)'/g)].map(x=>x[1]);
const exact=()=>['TAP version 13',...labels.map((n,i)=>'ok '+(i+1)+' - '+n),
 '1..167','# tests 167','# suites 0','# pass 167','# fail 0',
 '# cancelled 0','# skipped 0','# todo 0','# duration_ms 14820.123',''].join('\n');
test('v7.102 accepts exactly terminal canonical original 167-case TAP',()=>{
 const r=validate(exact());assert.equal(r.test_cases,167);assert.equal(r.release_approved,false);
});
test('v7.102 rejects terminal duration missing',()=>{
 assert.throws(()=>validate(exact().replace('# duration_ms 14820.123\n','')),/TAP footer/);
});
test('v7.102 rejects nonnumeric, negative and zero duration',()=>{
 for(const bad of ['bogus','-1','0','Infinity','NaN']){
  assert.throws(()=>validate(exact().replace('14820.123',bad)),/Missing canonical terminal TAP duration|Invalid original TAP duration/);
 }
});
test('v7.102 rejects any extra output after final duration marker',()=>{
 assert.throws(()=>validate(exact()+'# malicious postscript\n'),/TAP footer/);
});
test('v7.102 rejects duplicate duration marker',()=>{
 assert.throws(()=>validate(exact()+'# duration_ms 1\n'),/TAP footer/);
});
test('v7.102 rejects reordered summary fields',()=>{
 assert.throws(()=>validate(exact().replace('# suites 0\n# pass 167','# pass 167\n# suites 0')),/TAP footer order/);
});
test('v7.102 rejects extra plan-adjacent summary text',()=>{
 assert.throws(()=>validate(exact().replace('1..167\n','1..167\n# inserted extra footer\n')),/TAP footer/);
});
test('v7.102 rejects truncated suite counter',()=>{
 assert.throws(()=>validate(exact().replace('# suites 0\n','')),/TAP footer/);
});
test('v7.102 rejects noncanonical suite result',()=>{
 assert.throws(()=>validate(exact().replace('# suites 0','# suites 167')),/TAP footer order/);
});
test('v7.102 rejects a plan inserted before last original test',()=>{
 const victim='ok 167 - '+labels[166]+'\n1..167';
 const misplaced='1..167\nok 167 - '+labels[166];
 assert.throws(()=>validate(exact().replace(victim,misplaced)),/TAP footer|TAP plan/);
});
