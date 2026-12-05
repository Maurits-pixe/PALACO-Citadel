'use strict';
// v7.79 bounded proof-contract smoke checks; no publication/authority.
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const base=__dirname;
const modules=[
 'github-attestation-witness-continuity-checkpoint-witness.cjs',
 'github-attestation-witness-attestation-checkpoint-continuity-checkpoint.cjs',
 'github-attestation-witness-attestation-checkpoint-continuity.cjs',
 'github-attestation-witness-attestation-continuity-checkpoint-witness.cjs',
 'github-attestation-witness-checkpoint-attestation-continuity-checkpoint.cjs',
 'github-attestation-witness-checkpoint-attestation-continuity.cjs',
 'github-attestation-witness-checkpoint-attestation.cjs',
 'github-attestation-checkpoint-witness-continuity-checkpoint.cjs'
];
const verifyExports=[
 'verifyCheckpointWitness','verifyWitnessContinuityCheckpoint','verifyContinuity',
 'verifyAttestationContinuityCheckpointWitness','verifyAttestationContinuityCheckpoint',
 'verifyContinuity','verifyCheckpointAttestation','verifyWitnessContinuityCheckpoint'
];
test('v7.79 all eight cryptographic lineage modules are importable and fail closed',()=>{
 assert.equal(modules.length,verifyExports.length);
 for(let i=0;i<modules.length;i++){
  const m=require(path.join(base,modules[i]));
  assert.equal(typeof m[verifyExports[i]],'function',modules[i]);
  assert.throws(()=>m[verifyExports[i]](),Error,modules[i]);
  assert.throws(()=>m[verifyExports[i]]({}),Error,modules[i]);
 }
});
test('v7.79 signed checkpoint and witness domains are unique and domain-separated',()=>{
 const found=new Set();
 for(const name of modules){
  const m=require(path.join(base,name));
  if(!('DOMAIN' in m))continue;
  assert.equal(typeof m.DOMAIN,'string');
  assert.match(m.DOMAIN,/^PALACO-CITADEL-[A-Z0-9-]+-V1\n$/);
  assert.ok(!found.has(m.DOMAIN),'Duplicate signature domain: '+name);
  found.add(m.DOMAIN);
 }
 assert.equal(found.size,6);
});
test('v7.79 original proof verifiers enforce strict HOLD/DENY outputs and Ed25519',()=>{
 for(const name of modules){
  const text=fs.readFileSync(path.join(base,name),'utf8');
  assert.match(text,/release_approved:false/);
  assert.match(text,/publication:'DENY'/);
  assert.match(text,/decision:'HOLD'/);
  assert.match(text,/remote_custody_proven:false/);
  assert.doesNotMatch(text,/\b(?:child_process|execSync|spawnSync|fetch\s*\()\b/);
  if(name.includes('checkpoint')&&!name.endsWith('continuity.cjs')){
   assert.match(text,/crypto\.verify\(null,/);
   assert.match(text,/ed25519/);
  }
 }
});
test('v7.79 independent checkpoint fingerprint cannot be substituted',()=>{
 const {verifyCheckpointWitness}=require('./github-attestation-witness-continuity-checkpoint-witness.cjs');
 const bogus=Buffer.from('{}');
 const args={checkpointBytes:bogus,witnessBytes:bogus,contexts:[],now:Date.now(),
  externalCheckpointSha256:'0'.repeat(64),witnessTrust:{
   witnessId:'separate-test',operatorDomain:'test-domain',
   archiveOperatorDomain:'archive-owner',status:'ACTIVE',
   spkiSha256:'1'.repeat(64),publicKeyPem:'invalid'}};
 assert.throws(()=>verifyCheckpointWitness(args),/independently pinned/);
 const randomKey=crypto.generateKeyPairSync('ed25519');
 assert.ok(randomKey.publicKey.asymmetricKeyType==='ed25519');
});

// v7.80: regression provenance labels must follow their actual fixture modules.
test('v7.80 historical regression names track v7.72 and v7.75 fixtures',()=>{
 const source=fs.readFileSync(path.join(base,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
 const sections=[
  ['const {entryFor:v72Entry','const {verifyAttestationContinuityCheckpoint:v73Verify','v7.72','v7.66'],
  ['const {entryFor:v75Entry','const {verifyWitnessContinuityCheckpoint:v76Verify','v7.75','v7.69']
 ];
 for(const [begin,end,expected,stale] of sections){
  const a=source.indexOf(begin),b=source.indexOf(end,a);
  assert.ok(a>=0&&b>a,'Missing module-boundary markers: '+expected);
  const section=source.slice(a,b);
  assert.equal(section.split("test('"+expected).length-1,5,expected+' expected five regression names');
  assert.equal(section.split("test('"+stale).length-1,0,stale+' stale regression name');
 }
});

// v7.80.1: ensure the v7.76→v7.77 proof test fixtures cannot silently roll back to stale anchors.
test('v7.80.1 checkpoint and witness fixtures bind the correct historical proof heads',()=>{
 const source=fs.readFileSync(path.join(base,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
 const a=source.indexOf('const {verifyWitnessContinuityCheckpoint:v76Verify');
 const b=source.indexOf('const {verifyCheckpointWitness:v77Verify',a);
 assert.ok(a>=0&&b>a,'Missing v7.76 fixture boundary');
 const v76=source.slice(a,b),v77=source.slice(b);
 assert.match(v76,/latestAttestationPin:v73Head,latestWitnessPin:v70Head,/);
 assert.match(v76,/latestPublicationPin:v61Head,latestUpstreamWitnessPin:v64Head,/);
 assert.match(v76,/externalWitnessHistoryPin:v76Head/);
 assert.doesNotMatch(v76,/latestUpstreamWitnessPin:v58Head/);
 assert.match(v77,/checkpoint_sha256:sha\(v76Proof\(\)\)/);
 assert.match(v77,/witness_history_sha256:sha\(v76History\)/);
 assert.match(v77,/externalCheckpointSha256:sha\(v76Proof\(\)\)/);
 assert.match(v77,/upstream_witness_sequence:v70Head.sequence/);
});
