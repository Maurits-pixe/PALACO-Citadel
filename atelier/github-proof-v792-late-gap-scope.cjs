'use strict';
// v7.92: fail-closed original-source selection, independent of runtime assertions.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const stage=Number(process.argv[2]);
assert.ok([70,71,73,74].includes(stage),'Explicit allowlisted late-history stage required');
const original=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const prefix=fs.readFileSync(path.join(__dirname,'.generated-proof-regression-v72.test.cjs'),'utf8');
assert.ok(original.startsWith(prefix),'Selected source prefix differs from original');
const labels=[...prefix.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
assert.equal(labels.length,152,'Late source prefix must contain 152 original declarations');
assert.equal(new Set(labels).size,labels.length,'Original test labels must remain unique');
const selected=labels.filter(name=>name.startsWith('v7.'+stage+' '));
assert.equal(selected.length,5,'Each late historical stage must contain exactly five original tests');
assert.match(selected[0],/signs|signed|checkpoint|history|witness|attestation|attester|Ed25519/i,'Positive original proof test missing');
for(const label of selected.slice(1))assert.match(label,/rejects|refuses|denies|detects|blocks/i,'Original negative regression missing');
process.stdout.write(JSON.stringify({
 schema:'palaco.citadel.atelier.original-late-history-gap/1',
 original_sha256:crypto.createHash('sha256').update(original).digest('hex'),
 prefix_sha256:crypto.createHash('sha256').update(prefix).digest('hex'),
 declared_original_tests:labels.length,selected_version:'v7.'+stage,
 selected_case_count:selected.length,selected_case_labels:selected,
 stage_test_pass_attested:false,full_history_verified:false,
 release_approved:false,decision:'HOLD',publication:'DENY'
})+'\n');
