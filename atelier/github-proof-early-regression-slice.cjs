'use strict';
// v7.81 — isolated early-history test subset; never a substitute for full regression.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const root=__dirname;
const source=fs.readFileSync(path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const marker='const {entryFor:v57Entry,entryHash:v57Hash,verifyContinuity:v57Verify}=';
const at=source.indexOf(marker);
if(at<10000||source.indexOf(marker,at+1)!==-1)throw Error('Missing/ambiguous signed-proof fixture boundary');
const prefix=source.slice(0,at);
const labels=[...prefix.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
if(labels.length<40||!labels.some(x=>x.startsWith('v7.46 ')))throw Error('Early history regression sample incomplete');
const dest=path.join(root,'.generated-early-proof-regressions.test.cjs');
fs.writeFileSync(dest,prefix,'utf8');
process.stdout.write(JSON.stringify({
 stage:'v7.45-v7.56',declared_tests:labels.length,
 prefix_sha256:crypto.createHash('sha256').update(prefix).digest('hex'),
 note:'v7.57+ excluded; this result does not attest later evidence'
})+'\n');
