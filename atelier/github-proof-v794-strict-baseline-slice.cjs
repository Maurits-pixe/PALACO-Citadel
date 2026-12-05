'use strict';
// v7.94: construct a strict six-test original source prefix; no regex filtering.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const assert=require('node:assert/strict');
const root=__dirname;
const original=fs.readFileSync(path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const boundary="test('v7.46 separately signed entire original witness history remains HOLD/DENY'";
const index=original.indexOf(boundary);
assert.ok(index>10000,'Original v7.46 boundary missing or unexpectedly early');
assert.equal(original.lastIndexOf(boundary),index,'Ambiguous original v7.46 boundary');
const prefix=original.slice(0,index);
const originalNames=[...original.matchAll(/test\('([^']+)'/g)].map(x=>x[1]);
const names=[...prefix.matchAll(/test\('([^']+)'/g)].map(x=>x[1]);
assert.equal(originalNames.length,167,'Original full history declaration count drift');
assert.equal(names.length,6,'Original baseline slice must register exactly 6 tests');
assert.equal(new Set(names).size,6,'Original baseline names must be distinct');
assert.deepEqual(names,[
 'two signed attestation witnesses form a hash-linked HOLD-only continuity',
 'replayed observation, original envelope or externally spent ID fail closed',
 'minimum continuity floor and all five external latest pins prevent rollback and split-view',
 'tampered upstream attestation evidence and forged authorization cannot pass',
 'signer substitution, signed time reversal and broken hash link are denied',
 'original Ed25519 signature mutation, noncanonical continuity and zero floor rejected'
],'Original baseline names drifted');
const output=path.join(root,'.generated-original-six-baseline.test.cjs');
fs.writeFileSync(output,prefix,'utf8');
process.stdout.write(JSON.stringify({
 schema:'palaco.citadel.atelier.original-six-case-source-slice/1',
 original_sha256:crypto.createHash('sha256').update(original).digest('hex'),
 strict_original_prefix_sha256:crypto.createHash('sha256').update(prefix).digest('hex'),
 declared_tests:6,
 full_original_declarations:167,
 execution_pass_attested:false,full_history_verified:false,
 release_approved:false,decision:'HOLD',publication:'DENY'
})+'\n');
