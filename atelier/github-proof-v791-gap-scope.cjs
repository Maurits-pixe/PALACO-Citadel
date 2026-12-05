'use strict';
// v7.91: fail-closed inventory for original v7.64/65 and v7.67/68 regressions.
// Static audit only; execution PASS must come from the separate Node.js runner.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const stage=Number(process.argv[2]);
const prefixByStage=Object.freeze({64:63,65:63,67:66,68:66});
assert.ok(Object.hasOwn(prefixByStage,stage),'Explicit allowlisted historical stage required');
const prefixStage=prefixByStage[stage];
const pathToOriginal=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const original=fs.readFileSync(pathToOriginal,'utf8');
const sourcePath=path.join(__dirname,'.generated-proof-regression-v'+prefixStage+'.test.cjs');
const prefix=fs.readFileSync(sourcePath,'utf8');
assert.ok(original.startsWith(prefix),'Selected test source is not an exact unchanged original prefix');
const names=[...prefix.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const expectedCount=prefixStage===63?107:122;
assert.equal(names.length,expectedCount,'Original source declaration count drift');
assert.equal(new Set(names).size,names.length,'Duplicate original test labels');
const matched=names.filter(name=>name.startsWith('v7.'+stage+' '));
assert.equal(matched.length,5,'Missing or additional version-specific tests');
const expectedKinds=[
 /signed|checkpoint|history|continuity|witness|attestation/i,
 /reject|denies|refuses/i,
 /reject|denies|refuses/i,
 /reject|denies|refuses|detects/i,
 /reject|denies|refuses/i
];
for(let i=0;i<5;i++)assert.match(matched[i],expectedKinds[i],'Unexpected case order '+(i+1));
process.stdout.write(JSON.stringify({
 schema:'palaco.citadel.atelier.original-history-gap-scope/1',
 source:'atelier/github-checkpoint-attestation-witness-continuity.test.cjs',
 original_sha256:crypto.createHash('sha256').update(original).digest('hex'),
 prefix_sha256:crypto.createHash('sha256').update(prefix).digest('hex'),
 stage:'v7.'+stage,
 selected_case_count:matched.length,
 selected_case_labels:matched,
 stage_execution_attested:false,
 full_history_verified:false,
 decision:'HOLD',publication:'DENY',release_approved:false
})+'\n');
