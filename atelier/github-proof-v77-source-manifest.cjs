'use strict';
// v7.86 strict original-source v7.77 test selection manifest (read-only).
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const source=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const names=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const stage=names.filter(name=>name.startsWith('v7.77 '));
if(names.length!==167||stage.length!==5||new Set(names).size!==names.length){
 throw new Error('Unapproved proof regression source/test count drift');
}
const expected=[
 'v7.77 Ed25519 witness independently binds exact v7.76 checkpoint under HOLD',
 'v7.77 refuses changed original checkpoint and missing or divergent SHA-256 pin',
 'v7.77 rejects invalid signature, forged GO and spent attestation replay',
 'v7.77 denies checkpoint signer/historical operator overlap and forged SPKI',
 'v7.77 rejects altered historic anchor, noncanonical signed envelope and stale time'
];
if(JSON.stringify(stage)!==JSON.stringify(expected)){
 throw new Error('Final witness proof regression labels or order changed unexpectedly');
}
process.stdout.write(JSON.stringify({
 module:'atelier/github-checkpoint-attestation-witness-continuity.test.cjs',
 source_sha256:crypto.createHash('sha256').update(source).digest('hex'),
 all_registered_tests:names.length,
 selected_stage:'v7.77',
 selected_tests:stage,
 release_authorized:false,
 decision:'HOLD',
 publication:'DENY'
})+'\n');
