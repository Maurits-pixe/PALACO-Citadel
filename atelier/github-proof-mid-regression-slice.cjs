'use strict';
// v7.82 — deterministic original-source slices for bounded mid-history proof regressions.
// A PASS for one slice never attests to other generations or GO authority.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const stages=Object.freeze({
 '57':Object.freeze({boundary:'const {entryFor:v63Entry,entryHash:v63Hash,verifyContinuity:v63Verify}=',label:'v7.57',minimum:65}),
 '63':Object.freeze({boundary:'const {entryFor:v66Entry,entryHash:v66Hash,verifyContinuity:v66Verify}=',label:'v7.63',minimum:90}),
 '66':Object.freeze({boundary:'const {entryFor:v69Entry,entryHash:v69Hash,verifyContinuity:v69Verify}=',label:'v7.66',minimum:105}),
 '69':Object.freeze({boundary:'const {entryFor:v72Entry,entryHash:v72Hash,verifyContinuity:v72Verify}=',label:'v7.69',minimum:120}),
 '72':Object.freeze({boundary:'const {entryFor:v75Entry,entryHash:v75Hash,verifyContinuity:v75Verify}=',label:'v7.72',minimum:145}),
 '75':Object.freeze({boundary:'const {verifyWitnessContinuityCheckpoint:v76Verify',label:'v7.75',minimum:150}),
 '76':Object.freeze({boundary:'const {verifyCheckpointWitness:v77Verify',label:'v7.76',minimum:160})
});
const chosen=process.argv[2];
if(!Object.hasOwn(stages,chosen))throw Error('Explicit allowlisted stage 57, 63, 66, 69, 72, 75 or 76 required');
const stage=stages[chosen];
const root=__dirname;
const source=fs.readFileSync(path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const at=source.indexOf(stage.boundary);
if(at<10000||source.indexOf(stage.boundary,at+1)!==-1)throw Error('Missing or ambiguous source slice boundary');
const prefix=source.slice(0,at);
const labels=[...prefix.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const matching=labels.filter(name=>name.startsWith(stage.label+' '));
if(labels.length<stage.minimum||matching.length!==5)throw Error('Incomplete stage source proof regression fixtures');
const filename='.generated-proof-regression-v'+chosen+'.test.cjs';
fs.writeFileSync(path.join(root,filename),prefix,'utf8');
process.stdout.write(JSON.stringify({
 stage:chosen,source:'github-checkpoint-attestation-witness-continuity.test.cjs',
 prefix_sha256:crypto.createHash('sha256').update(prefix).digest('hex'),
 declared_tests:labels.length,stage_regressions:matching.length,
 scope:'original-prefix only',decision:'HOLD',publication:'DENY'
})+'\n');
