'use strict';
// v7.93 original six baseline regressions: source-scope audit, not a PASS claim.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const root=__dirname;
const original=fs.readFileSync(path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const prefix=fs.readFileSync(path.join(root,'.generated-early-proof-regressions.test.cjs'),'utf8');
assert.ok(original.startsWith(prefix),'Early source must be an unmodified exact original prefix');
const names=[...prefix.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
assert.equal(names.length,62,'Expected exact early proof regression declarations');
assert.equal(new Set(names).size,62,'Original test labels must be unique');
const baseline=names.filter(name=>!/^v7\.\d+ /.test(name));
const expected=[
 'two signed attestation witnesses form a hash-linked HOLD-only continuity',
 'replayed observation, original envelope or externally spent ID fail closed',
 'minimum continuity floor and all five external latest pins prevent rollback and split-view',
 'tampered upstream attestation evidence and forged authorization cannot pass',
 'signer substitution, signed time reversal and broken hash link are denied',
 'original Ed25519 signature mutation, noncanonical continuity and zero floor rejected'
];
assert.deepEqual(baseline,expected,'Original six baseline case labels/order have drifted');
assert.equal(names.length-baseline.length,56,'Unexpected versioned early regression count');
process.stdout.write(JSON.stringify({
 schema:'palaco.citadel.atelier.original-base-proof-inventory/1',
 original_sha256:crypto.createHash('sha256').update(original).digest('hex'),
 exact_original_prefix_sha256:crypto.createHash('sha256').update(prefix).digest('hex'),
 total_prefix_declarations:names.length,
 selected_original_baseline:baseline.length,
 excluded_versioned_regressions:56,
 runtime_pass_attested:false,full_history_verified:false,
 decision:'HOLD',release_approved:false
})+'\n');
