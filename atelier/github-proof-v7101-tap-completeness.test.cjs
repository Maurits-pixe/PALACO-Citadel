'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {validate}=require('./github-proof-v7100-unpartitioned-gate.cjs');
const source=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const names=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const valid=()=>['TAP version 13',...names.map((n,i)=>'ok '+(i+1)+' - '+n),
 '1..167','# tests 167','# suites 0','# pass 167','# fail 0',
 '# cancelled 0','# skipped 0','# todo 0','# duration_ms 14820',''].join('\n');
test('v7.101 accepts exactly one complete original TAP plan and footer',()=>{
 const r=validate(valid());assert.equal(r.test_cases,167);assert.equal(r.release_approved,false);
});
test('v7.101 denies missing original test plan',()=>{
 assert.throws(()=>validate(valid().replace('1..167\n','')),/exactly one complete TAP plan/);
});
test('v7.101 denies reduced or increased original TAP plan',()=>{
 for(const count of [0,166,168])assert.throws(
  ()=>validate(valid().replace('1..167','1..'+count)),
  /TAP plan must declare exactly 167|Noncanonical TAP plan/);
});
test('v7.101 denies repeated original test plan',()=>{
 assert.throws(()=>validate(valid().replace('1..167','1..167\n1..167')),/exactly one complete TAP plan/);
});
test('v7.101 denies repeated TAP version headers',()=>{
 assert.throws(()=>validate(valid()+'TAP version 13\n'),/Repeated TAP version declaration/);
});
test('v7.101 denies incomplete TAP version header',()=>{
 assert.throws(()=>validate(valid().replace('TAP version 13','TAP version 12')),/Original TAP v13 header missing/);
});
test('v7.101 denies TAP test result appended after summary footer',()=>{
 assert.throws(()=>validate(valid()+'ok 168 - forged result\n'),/Test result appears after TAP summary/);
});
test('v7.101 denies TAP plan appended after summary footer',()=>{
 assert.throws(()=>validate(valid()+'1..167\n'),/TAP plan must precede summary footer/);
});
test('v7.101 denies missing six-counter footer even when case list is complete',()=>{
 assert.throws(()=>validate(valid().replace('# todo 0\n','')),/Six TAP summary counters/);
});
test('v7.101 denies fabricated unnumbered TAP result',()=>{
 assert.throws(()=>validate(valid()+'ok - forged test\n'),/Noncanonical TAP test result/);
});
