'use strict';
// v7.89 — verify original v7.58–v7.62 proof regression selection.
// Scope accounting only; no runtime validation claim, no authority issued.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const source=fs.readFileSync(path.join(__dirname,'.generated-proof-regression-v57.test.cjs'),'utf8');
const names=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
assert.equal(names.length,92,'Expected exactly 92 original declarations through v7.62');
assert.equal(new Set(names).size,92,'Original test labels must be unique');
const selected=names.filter(name=>/^v7\.(58|59|60|61|62) /.test(name));
assert.equal(selected.length,25,'Exactly 25 mid-history regressions are required');
const counts={};
for(const name of selected){
 const stage=Number(name.match(/^v7\.(\d+) /)[1]);
 counts[stage]=(counts[stage]||0)+1;
}
for(let stage=58;stage<=62;stage++)assert.equal(counts[stage],5,'Missing original v7.'+stage+' regressions');
assert.equal(names.length-selected.length,67,'Other original source declarations must remain out of selected scope');
process.stdout.write(JSON.stringify({
 schema:'palaco.citadel.atelier.original-proof-regression-selection/1',
 source:'atelier/.generated-proof-regression-v57.test.cjs',
 prefix_sha256:crypto.createHash('sha256').update(source).digest('hex'),
 declared_tests:92,selected_tests:25,excluded_tests:67,
 selected_versions:['v7.58','v7.59','v7.60','v7.61','v7.62'],
 execution_results_attested:false,full_history_verified:false,
 release_approved:false,decision:'HOLD',publication:'DENY'
})+'\n');
