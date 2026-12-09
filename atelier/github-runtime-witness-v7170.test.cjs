'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {BASELINE,sha,digest,buildManifest,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
const {createLedger,receiptFor}=require('./github-execution-evidence-v7168.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const {WITNESS_DOMAIN,measureBinary,measureRuntime,runtimeEnvelope,validateEvidence,payloadFor,verifyDualWitness}=require('./github-runtime-witness-v7170.cjs');
function fixture(){
 const manifest=buildManifest(process.env.PALACO_PROVENANCE_BASELINE),ledger=createLedger();
 const frame={sha256:'a'.repeat(64),input_sha256:'b'.repeat(64)},out='c'.repeat(64);
 const expectedChallenge=ledger.challenge(frame,out,'d'.repeat(64),'e'.repeat(64));
 const result={schema:'palaco.citadel.cross-process-mutation/1',frame_sha256:frame.sha256,input_sha256:frame.input_sha256,output_sha256:out,
 outcomes:PROBES.map(p=>({name:p.name,outcome:'EXPECTED_REJECTION'})),restored:true,all_expected:true,authorization:'DENY',release_approved:false};
 const receipt=receiptFor(expectedChallenge,result);
 const required=['github-execution-worker-v7168.cjs','github-context-worker-v7167.cjs','github-receipt-witness-history-checkpoint-publication-receipts.cjs'];
 const loaded=manifest.rows.filter(r=>required.includes(r.name));
 const closure={baseline:BASELINE,manifest_sha256:manifest.manifest_sha256,loaded,loaded_sha256:digest('loaded',loaded)};
 const expectedRuntime={schema:'palaco.citadel.node-runtime-measurement/1',binary_sha256:'f'.repeat(64),binary_bytes:123,node_version:'v22.1.0',platform:'linux',arch:'x64',modules_abi:'127',openssl:'3.0.0'};
 const e=runtimeEnvelope(envelopeFor(receipt,closure),expectedRuntime);
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const externalWitnessPins=keys.map(k=>sha(k.publicKey.export({format:'der',type:'spki'})));
 const payload=payloadFor(e,externalWitnessPins);
 const witnesses=keys.map((k,i)=>({id:'witness-'+i,publicKeyPem:k.publicKey.export({format:'pem',type:'spki'}),spki_sha256:externalWitnessPins[i],
 signature:crypto.sign(null,Buffer.from(WITNESS_DOMAIN+JSON.stringify(payload)),k.privateKey).toString('base64url')}));
 return {e,trust:{expectedChallenge,manifest,expectedRuntime,externalEvidenceSha:e.evidence_sha256,externalWitnessPins,payload,witnesses}};
}
test('v7.170 exact binary measurement detects byte changes',()=>{const d=fs.mkdtempSync(path.join(os.tmpdir(),'citadel-7170-'));try{const f=path.join(d,'runtime');fs.writeFileSync(f,'abc');const a=measureBinary(f);assert.equal(a.binary_sha256,sha(Buffer.from('abc')));fs.writeFileSync(f,'abd');assert.notEqual(measureBinary(f).binary_sha256,a.binary_sha256);}finally{fs.rmSync(d,{recursive:true,force:true});}});
test('v7.170 runtime measurement stable and bound to actual local executable',()=>{const a=measureRuntime();assert.deepEqual(a,measureRuntime());assert.equal(a.node_version,process.version);assert.equal(a.arch,process.arch);});
test('v7.170 runtime evidence matches independent expected record and historical closure',()=>{const {e,trust}=fixture();assert.equal(validateEvidence(e,trust),3);});
test('v7.170 dual signatures verify without execution or organization independence claim',()=>{const {e,trust}=fixture(),r=verifyDualWitness(e,trust);assert.equal(r.witness_signatures_verified,2);assert.equal(r.runtime_execution_truth_verified,false);assert.equal(r.independent_organizations_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.170 rejects wrong runtime binary or ABI anchor',()=>{const {e,trust}=fixture();for(const p of [{binary_sha256:'0'.repeat(64)},{modules_abi:'999'}])assert.throws(()=>verifyDualWitness(e,{...trust,expectedRuntime:{...trust.expectedRuntime,...p}}),/Runtime anchor mismatch/);});
test('v7.170 rejects wrong evidence digest and altered envelope',()=>{const {e,trust}=fixture();assert.throws(()=>verifyDualWitness(e,{...trust,externalEvidenceSha:'0'.repeat(64)}));assert.throws(()=>verifyDualWitness({...e,authorization:'GO'},trust));});
test('v7.170 rejects duplicate witness keys or identities',()=>{const {e,trust}=fixture();assert.throws(()=>verifyDualWitness(e,{...trust,externalWitnessPins:[trust.externalWitnessPins[0],trust.externalWitnessPins[0]]}));assert.throws(()=>verifyDualWitness(e,{...trust,witnesses:[trust.witnesses[0],trust.witnesses[0]]}));});
test('v7.170 rejects one missing or forged signature',()=>{const {e,trust}=fixture();assert.throws(()=>verifyDualWitness(e,{...trust,witnesses:trust.witnesses.slice(0,1)}));const w=trust.witnesses[1],s=Buffer.from(w.signature,'base64url');s[0]^=1;assert.throws(()=>verifyDualWitness(e,{...trust,witnesses:[trust.witnesses[0],{...w,signature:s.toString('base64url')}]}));});
test('v7.170 rejects challenge replay against different nonce',()=>{const {e,trust}=fixture();assert.throws(()=>verifyDualWitness(e,{...trust,expectedChallenge:{...trust.expectedChallenge,nonce:'0'.repeat(64)}}));});
test('v7.170 witness payload binds runtime, loaded closure and receipt',()=>{const {e,trust}=fixture();assert.equal(trust.payload.runtime_binary_sha256,e.runtime.binary_sha256);assert.throws(()=>verifyDualWitness(e,{...trust,payload:{...trust.payload,dependency_loaded_sha256:'0'.repeat(64)}}));});
test('v7.170 rejects wrong SPKI for otherwise signed evidence',()=>{const {e,trust}=fixture();const w=trust.witnesses[0];assert.throws(()=>verifyDualWitness(e,{...trust,witnesses:[{...w,publicKeyPem:trust.witnesses[1].publicKeyPem},trust.witnesses[1]]}));});
