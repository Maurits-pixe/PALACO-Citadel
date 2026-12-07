'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {attest,PIN,AUDIT}=require('./github-proof-v7104-review-only-evidence-handoff.cjs');
const check=(spec)=>[{id:spec.id,name:spec.name,head_sha:spec.sha,
 status:'completed',conclusion:'success',app:{slug:'github-actions'}}];
const log=()=>[
 '2026-12-07T14:24:20.4125000Z {',
 '2026-12-07T14:24:20.4126000Z   "pinned_commit": "'+PIN.sha+'",',
 '2026-12-07T14:24:20.4126000Z   "pinned_github_job_id": '+PIN.jobId+',',
 '2026-12-07T14:24:20.4126000Z   "original_source_sha256": "'+PIN.sourceSha256+'",',
 '2026-12-07T14:24:20.4126000Z   "original_executions": 167,',
 '2026-12-07T14:24:20.4126000Z   "original_passes": 167,',
 '2026-12-07T14:24:20.4126000Z   "unpartitioned_execution_reverified": true,',
 '2026-12-07T14:24:20.4126000Z   "go13": "DRAFT / HOLD / DENY",',
 '2026-12-07T14:24:20.4126000Z   "release_approved": false',
 '2026-12-07T14:24:20.4126000Z }'
].join('\n');
const ctx=()=>({originalChecks:check({id:PIN.jobId,name:PIN.checkName,sha:PIN.sha}),
 independentChecks:check(AUDIT),independentLog:log()});
test('v7.104 accepts exact successful independent proof for review only',()=>{
 const r=attest(ctx());
 assert.equal(r.verified_original_case_count,167);
 assert.equal(r.authorization,'DENY');
 assert.equal(r.evidence_purpose,'INDEPENDENT_REVIEW_ONLY');
 assert.equal(r.release_approved,false);
 assert.match(r.receipt_sha256,/^[a-f0-9]{64}$/);
});
test('v7.104 rejects forged independent GitHub head commit',()=>{
 const x=ctx();x.independentChecks[0].head_sha='a'.repeat(40);
 assert.throws(()=>attest(x),/Evidence commit mismatch/);
});
test('v7.104 rejects forged successful check from other provider',()=>{
 const x=ctx();x.independentChecks[0].app={slug:'third-party'};
 assert.throws(()=>attest(x),/Non GitHub-Actions check/);
});
test('v7.104 rejects incomplete and failed original CI check',()=>{
 for(const patch of [{status:'in_progress'},{conclusion:'failure'}]){
  const x=ctx();Object.assign(x.originalChecks[0],patch);
  assert.throws(()=>attest(x),/incomplete|did not succeed/);
 }
});
test('v7.104 refuses independently reported release approval',()=>{
 const x=ctx();x.independentLog=x.independentLog.replace('"release_approved": false','"release_approved": true');
 assert.throws(()=>attest(x),/attestation marker release_approved/);
});
test('v7.104 refuses altered original SHA-256 or case count',()=>{
 for(const [a,b] of [[PIN.sourceSha256,'0'.repeat(64)],['"original_executions": 167','"original_executions": 166']]){
  const x=ctx();x.independentLog=x.independentLog.replace(a,b);
  assert.throws(()=>attest(x),/attestation marker/);
 }
});
test('v7.104 refuses duplicate verification marker and split-view evidence',()=>{
 const x=ctx();x.independentLog+='\n"original_passes": 167';
 assert.throws(()=>attest(x),/attestation marker original_passes/);
});
test('v7.104 refuses a reused job ID or ambiguous independent CI checks',()=>{
 const x=ctx();x.independentChecks[0].id=PIN.jobId;
 assert.throws(()=>attest(x),/Evidence job ID mismatch/);
 const y=ctx();y.independentChecks.push({...y.independentChecks[0]});
 assert.throws(()=>attest(y),/ambiguous GitHub evidence check/);
});
test('v7.104 rejects oversized audit log without weakening HOLD',()=>{
 const x=ctx();x.independentLog+='X'.repeat(2*1024*1024);
 assert.throws(()=>attest(x),/oversized audit log/);
});
