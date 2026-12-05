'use strict';
// v7.87: static test-inventory completeness audit, NEVER evidence that tests passed.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const assert=require('node:assert/strict');
const root=__dirname;
const source=fs.readFileSync(path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const names=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const counts=new Map();
for(const name of names){
 const found=/^v7\.(\d+) /.exec(name);
 const stage=found?Number(found[1]):'original';
 counts.set(stage,(counts.get(stage)||0)+1);
}
assert.equal(names.length,167,'historical regression declarations must not silently disappear');
assert.equal(new Set(names).size,167,'historical regression names must remain unique');
assert.equal(counts.get('original'),6);
for(let stage=46;stage<=77;stage++){
 assert.equal(counts.get(stage),stage===47?6:5,'unexpected regression declaration count: v7.'+stage);
}
const separatelyScoped=[46,57,63,66,69,72,75,76,77];
for(const stage of separatelyScoped)assert.equal(counts.get(stage),5);
const declaredSliceCount=separatelyScoped.reduce((sum,stage)=>sum+counts.get(stage),0);
assert.equal(declaredSliceCount,45);
const notInSlices=names.length-declaredSliceCount;
assert.equal(notInSlices,122);
const expectedFiles=[
 'github-proof-early-regression-slice.cjs',
 'github-proof-mid-regression-slice.cjs',
 'github-proof-v77-source-manifest.cjs',
 'github-signed-proof-quick-contract.test.cjs'
];
for(const name of expectedFiles)assert.ok(fs.statSync(path.join(root,name)).isFile(),'Missing evidence scope module '+name);
const report={
 schema:'palaco.citadel.atelier.static-proof-test-inventory/1',
 source:'atelier/github-checkpoint-attestation-witness-continuity.test.cjs',
 sha256:crypto.createHash('sha256').update(source).digest('hex'),
 tests_declared:names.length,
 separately_scoped_declarations:declaredSliceCount,
 declarations_outside_selected_slices:notInSlices,
 stages_present:[...counts.keys()].map(String),
 separately_scoped_stages:separatelyScoped.map(x=>'v7.'+x),
 execution_results_attested:false,
 full_history_verified:false,
 go13:'DRAFT / HOLD / DENY',
 release_approved:false
};
process.stdout.write(JSON.stringify(report,null,2)+'\n');
