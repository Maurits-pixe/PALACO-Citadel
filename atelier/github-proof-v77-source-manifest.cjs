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
for(const label of stage){
 if(!label.includes('v7.76')&&!/(signature|SPKI|historic anchor|replay)/i.test(label)){
  throw new Error('Unexpected final witness regression label: '+label);
 }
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
