'use strict';
// Local executable measurement and review-only external dual-witness interface.
const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto');
const {envelopeFor,validateClosure}=require('./github-dependency-provenance-v7169.cjs');
const {verifyReceipt}=require('./github-execution-evidence-v7168.cjs');
const MAX_BINARY=256*1024*1024;
const DOMAIN='PALACO-CITADEL-RUNTIME-EXECUTION-V7170\0';
const WITNESS_DOMAIN='PALACO-CITADEL-EXTERNAL-RUNTIME-WITNESS-V7170\0';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const digest=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function measureBinary(file){
 const pre=fs.lstatSync(file,{bigint:true});
 assert.ok(pre.isFile()&&pre.size>0n&&pre.size<=BigInt(MAX_BINARY),'Invalid runtime binary');
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const a=fs.fstatSync(fd,{bigint:true});
  assert.ok(a.isFile()&&a.size>0n&&a.size<=BigInt(MAX_BINARY),'Invalid runtime size');
  const hash=crypto.createHash('sha256'),buf=Buffer.alloc(1024*1024);let count=0;
  while(count<Number(a.size)){
   const n=fs.readSync(fd,buf,0,Math.min(buf.length,Number(a.size)-count),null);
   assert.ok(n>0,'Truncated runtime binary');hash.update(buf.subarray(0,n));count+=n;
  }
  const b=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(file,{bigint:true});
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){
   assert.equal(pre[k],a[k],'Runtime changed before measurement');assert.equal(a[k],b[k],'Runtime changed during measurement');assert.equal(a[k],last[k],'Runtime path changed');
  }
  return {binary_sha256:hash.digest('hex'),binary_bytes:count};
 }finally{fs.closeSync(fd);}
}
function measureRuntime(){
 return Object.freeze({schema:'palaco.citadel.node-runtime-measurement/1',...measureBinary(fs.realpathSync(process.execPath)),
  node_version:process.version,platform:process.platform,arch:process.arch,modules_abi:process.versions.modules,openssl:process.versions.openssl});
}
function validateRuntime(r){
 assert.ok(r&&typeof r==='object'&&!Array.isArray(r),'Runtime record required');
 assert.deepEqual(Object.keys(r).sort(),['schema','binary_sha256','binary_bytes','node_version','platform','arch','modules_abi','openssl'].sort(),'Unexpected runtime fields');
 assert.equal(r.schema,'palaco.citadel.node-runtime-measurement/1');
 assert.ok(hex(r.binary_sha256)&&Number.isSafeInteger(r.binary_bytes)&&r.binary_bytes>0&&r.binary_bytes<=MAX_BINARY,'Invalid runtime binary measurement');
 for(const k of ['node_version','platform','arch','modules_abi','openssl'])assert.ok(typeof r[k]==='string'&&/^[A-Za-z0-9_.+-]{1,128}$/.test(r[k]),'Invalid runtime metadata');
 return r;
}
function runtimeEnvelope(dependencyEvidence,runtime){
 assert.deepEqual(dependencyEvidence,envelopeFor(dependencyEvidence.receipt,dependencyEvidence.closure),'Dependency envelope mismatch');
 validateRuntime(runtime);
 const body={schema:'palaco.citadel.runtime-execution-evidence/1',dependency_evidence:dependencyEvidence,runtime,authorization:'DENY',release_approved:false};
 return {...body,evidence_sha256:digest('evidence',body)};
}
function validateEvidence(e,{expectedChallenge,manifest,expectedRuntime,directory=__dirname}){
 assert.deepEqual(e,runtimeEnvelope(e.dependency_evidence,e.runtime),'Runtime envelope mismatch');
 validateRuntime(expectedRuntime);assert.deepEqual(e.runtime,expectedRuntime,'Runtime anchor mismatch');
 const d=e.dependency_evidence;
 verifyReceipt(d.receipt,expectedChallenge);
 return validateClosure(d.closure,manifest,directory);
}
function payloadFor(e,witnessPins){
 assert.ok(Array.isArray(witnessPins)&&witnessPins.length===2&&witnessPins.every(hex)&&new Set(witnessPins).size===2,'Two distinct witness pins required');
 return {schema:'palaco.citadel.runtime-dual-witness/1',evidence_sha256:e.evidence_sha256,
  runtime_binary_sha256:e.runtime.binary_sha256,dependency_manifest_sha256:e.dependency_evidence.closure.manifest_sha256,
  dependency_loaded_sha256:e.dependency_evidence.closure.loaded_sha256,receipt_sha256:e.dependency_evidence.receipt.receipt_sha256,
  witness_pins:[...witnessPins].sort(),purpose:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyDualWitness(e,{expectedChallenge,manifest,expectedRuntime,directory,externalEvidenceSha,externalWitnessPins,witnesses,payload}){
 const count=validateEvidence(e,{expectedChallenge,manifest,expectedRuntime,directory});
 assert.ok(hex(externalEvidenceSha)&&externalEvidenceSha===e.evidence_sha256,'Independent expected evidence digest required');
 assert.deepEqual(payload,payloadFor(e,externalWitnessPins),'Witness payload mismatch');
 assert.ok(Array.isArray(witnesses)&&witnesses.length===2,'Two witness signatures required');
 const seen=new Set(),ids=new Set(),message=Buffer.from(WITNESS_DOMAIN+JSON.stringify(payload));
 for(const w of witnesses){
  assert.deepEqual(Object.keys(w).sort(),['id','publicKeyPem','spki_sha256','signature'].sort());
  assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_.:-]{3,100}$/.test(w.id)&&!ids.has(w.id),'Distinct witness identities required');
  assert.ok(externalWitnessPins.includes(w.spki_sha256)&&!seen.has(w.spki_sha256),'Witness pin absent or reused');
  assert.ok(typeof w.publicKeyPem==='string'&&w.publicKeyPem.length<=4096,'Invalid witness public key');
  const key=crypto.createPublicKey(w.publicKeyPem);assert.equal(key.asymmetricKeyType,'ed25519');
  assert.equal(sha(key.export({format:'der',type:'spki'})),w.spki_sha256,'Witness SPKI mismatch');
  assert.ok(typeof w.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(w.signature),'Invalid witness signature encoding');
  const sig=Buffer.from(w.signature,'base64url');assert.equal(sig.length,64);assert.equal(sig.toString('base64url'),w.signature);
  assert.ok(crypto.verify(null,message,key,sig),'Witness signature rejected');
  seen.add(w.spki_sha256);ids.add(w.id);
 }
 return Object.freeze({schema:'palaco.citadel.runtime-dual-witness-verification/1',evidence_sha256:e.evidence_sha256,
  witness_signatures_verified:2,loaded_dependency_count:count,external_runtime_anchor_matched:true,
  runtime_execution_truth_verified:false,independent_organizations_verified:false,full_history_verified:false,
  authorization:'DENY',release_approved:false});
}
module.exports={MAX_BINARY,WITNESS_DOMAIN,measureBinary,measureRuntime,validateRuntime,runtimeEnvelope,validateEvidence,payloadFor,verifyDualWitness};
