'use strict';
// v7.88 scope accounting; this audits declarations, never asserts runtime PASS.
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const filename=path.join(__dirname,'.generated-early-proof-regressions.test.cjs');
const source=fs.readFileSync(filename,'utf8');
const names=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const stageCounts={};
for(const name of names){
 const found=/^v7\.(\d+) /.exec(name);
 const stage=found?Number(found[1]):'original';
 stageCounts[stage]=(stageCounts[stage]||0)+1;
}
assert.equal(names.length,62,'v7.45-56 source slice must contain 62 original tests');
assert.equal(new Set(names).size,62,'No duplicate original test labels');
assert.equal(stageCounts.original,6);
assert.equal(stageCounts[46],5);
let selected=0;
for(let version=47;version<=56;version++){
 const expected=version===47?6:5;
 assert.equal(stageCounts[version],expected,'Unexpected original test count v7.'+version);
 selected+=expected;
}
assert.equal(selected,51,'Expected 51 intermediate historical regressions');
process.stdout.write(JSON.stringify({
 stage:'v7.47-v7.56',
 source_prefix_sha256:crypto.createHash('sha256').update(source).digest('hex'),
 declared_original_tests:62,
 selected_original_tests:selected,
 excluded_baseline_and_v46:11,
 claimed_runtime_pass:false,
 full_history_verified:false,
 decision:'HOLD',publication:'DENY'
})+'\n');
