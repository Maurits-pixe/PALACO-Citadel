'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {validate}=require('./github-proof-v7100-unpartitioned-gate.cjs');
const source=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const names=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const exact=()=>[
 'TAP version 13',
 ...names.map((n,i)=>'ok '+(i+1)+' - '+n),
 '1..167','# tests 167','# suites 0','# pass 167','# fail 0',
 '# cancelled 0','# skipped 0','# todo 0','# duration_ms 14820'
].join('\n')+'\n';
test('v7.100 positive complete unsharded original regression transcript',()=>{
 const r=validate(exact());
 assert.equal(r.test_cases,167);assert.equal(r.unpartitioned_original_run_verified,true);
 assert.equal(r.release_approved,false);assert.equal(r.go13,'DRAFT / HOLD / DENY');
});
test('v7.100 rejects a missing original test despite successful-looking footer',()=>{
 const text=exact().replace('ok 23 - '+names[22]+'\n','');
 assert.throws(()=>validate(text),/did not execute all 167/);
});
test('v7.100 rejects test order swaps and altered names',()=>{
 const text=exact().replace('ok 22 - '+names[21],'ok 22 - '+names[22]);
 assert.throws(()=>validate(text),/order or names/);
});
test('v7.100 rejects reported skipped and cancelled historical tests',()=>{
 assert.throws(()=>validate(exact().replace('# skipped 0','# skipped 1')),/TAP footer/);
 assert.throws(()=>validate(exact().replace('# cancelled 0','# cancelled 1')),/TAP footer/);
});
test('v7.100 rejects any failed test and positive-looking footer',()=>{
 const text=exact().replace('ok 77 - '+names[76],'not ok 77 - '+names[76]);
 assert.throws(()=>validate(text),/failed cases/);
});
test('v7.100 rejects duplicate TAP footers',()=>{
 assert.throws(()=>validate(exact()+'# pass 167\n'),/Repeated TAP footer/);
});
test('v7.100 rejects incomplete TAP footer even with 167 original case names',()=>{
 assert.throws(()=>validate(exact().replace('# cancelled 0\n','')),/TAP footer/);
});
test('v7.100 rejects duplicate original case numbers',()=>{
 assert.throws(()=>validate(exact().replace('ok 167 - '+names[166],'ok 166 - '+names[166])),/ordinals/);
});
test('v7.100 rejects empty and oversized proof transcripts',()=>{
 assert.throws(()=>validate(''),/missing or exceeds/);
 assert.throws(()=>validate('x'.repeat(32*1024*1024+1)),/missing or exceeds/);
});
