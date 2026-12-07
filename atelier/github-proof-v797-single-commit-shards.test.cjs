'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const script=path.join(__dirname,'github-proof-v797-single-commit-shards.cjs');
const call=(...args)=>spawnSync(process.execPath,[script,...args],{encoding:'utf8',timeout:15000});
test('v7.97 exactly 24 original case scopes sum to 167 and are unique',()=>{
 const r=call('plan');assert.equal(r.status,0,r.stderr);
 const data=JSON.parse(r.stdout);assert.equal(data.shards.length,24);
 assert.equal(new Set(data.shards).size,24);assert.equal(data.count,167);
 assert.match(data.source_sha256,/^[a-f0-9]{64}$/);
});
for(const [key,count] of [['original',6],['v47to56',51],['v58to62',25],['v75case3',1],['v77',5]]){
 test('v7.97 original source-bound candidate shard '+key,()=>{
  const r=call('prepare',key);assert.equal(r.status,0,r.stderr);
  const data=JSON.parse(fs.readFileSync(path.join(__dirname,'.generated-v797-'+key+'.json'),'utf8'));
  assert.equal(data.count,count);
  assert.equal(data.selected.length,count);
  assert.equal(new Set(data.selected).size,count);
  assert.equal(data.release_approved,false);
  assert.ok(r.stdout.startsWith('^(?:'));
 });
}
test('v7.97 rejects unknown shard fail closed',()=>{
 const r=call('prepare','not-allowlisted');assert.notEqual(r.status,0);
 assert.match(r.stderr,/Unknown original case scope/);
});
test('v7.97 execution attestation rejects absent original TAP evidence',()=>{
 const prep=call('prepare','original');assert.equal(prep.status,0,prep.stderr);
 const tap=path.join(__dirname,'.generated-v797-original.tap');
 fs.writeFileSync(tap,'# tests 6\n# pass 6\n# fail 0\n# skipped 0\n');
 const r=call('validate','original');assert.notEqual(r.status,0);
 assert.match(r.stderr,/Actual executed TAP test names differ/);
});
test('v7.97 rejects incomplete aggregate evidence',()=>{
 const dir=path.join(__dirname,'.generated-v797-empty-receipts');
 fs.mkdirSync(dir,{recursive:true});
 const r=call('aggregate',dir);assert.notEqual(r.status,0);
});
