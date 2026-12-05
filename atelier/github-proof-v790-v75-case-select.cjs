'use strict';
// v7.90: select exactly one original v7.75 case, without changing its code.
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const index=Number(process.argv[2]);
assert.ok(Number.isInteger(index)&&index>=1&&index<=5,'Explicit case index from 1 to 5 required');
const source=fs.readFileSync(path.join(__dirname,'.generated-proof-regression-v75.test.cjs'),'utf8');
const labels=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const stage=labels.filter(name=>name.startsWith('v7.75 '));
const expected=[
 'v7.75 two independently signed attestation checkpoint witnesses remain HOLD in SHA chain',
 'v7.75 rejects replayed or externally spent observation and tampered original Ed25519',
 'v7.75 refuses external floor rollback and latest attestation/witness split-view',
 'v7.75 detects silent signing-key replacement, broken predecessor and forged GO',
 'v7.75 refuses original attestation fork, missing proof and noncanonical history'
];
assert.equal(labels.length,157,'v7.75 original-source prefix declaration count changed');
assert.deepEqual(stage,expected,'v7.75 exact original test labels/order changed');
assert.equal(new Set(labels).size,labels.length,'Original test labels are not unique');
const label=stage[index-1];
console.error(JSON.stringify({
 stage:'v7.75',case:index,selected_test:label,
 original_prefix_sha256:crypto.createHash('sha256').update(source).digest('hex'),
 all_declarations_in_prefix:labels.length,stage_declarations:stage.length,
 full_history_verified:false,release_approved:false,decision:'HOLD',publication:'DENY'
}));
process.stdout.write('^'+label.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'$\n');
