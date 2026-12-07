'use strict';
// v7.103: independent, read-only reattestation of the first PASS of the single-process
// original 167-case history. No authorization is inferred from this evidence.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const assert=require('node:assert/strict');
const {verifyJobLog,fetchVerifiedJobLog}=require('./github-proof-v796-job-log-attestation.cjs');
const REPO='Maurits-pixe/PALACO-Citadel';
const PIN=Object.freeze({
 sha:'79ef712da2e5177f32abefa1f9cc9f557a7db077',
 jobId:146504866613,
 checkName:'Single unsharded original 167-case cryptographic regression (bounded)',
 sourceSha256:'8d4d081d76a9d272698f450d4ec0e6af2f4d592f5f0d3690c023f62dc6ab93d3'
});
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const originalFile=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const originalSource=fs.readFileSync(originalFile,'utf8');
const labels=[...originalSource.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
assert.equal(labels.length,167,'Original source must register 167 tests');
assert.equal(new Set(labels).size,167,'Original test labels must be unique');
assert.equal(hash(originalSource),PIN.sourceSha256,'Source bytes differ from successful unsharded candidate');
function verifyEvidence(checks,log){
 assert.ok(Array.isArray(checks)&&checks.length>0&&checks.length<100,'Invalid or unbounded check list');
 const named=checks.filter(x=>x.name===PIN.checkName);
 assert.equal(named.length,1,'Missing or ambiguous pinned original full-history check');
 const job=named[0];
 assert.equal(job.id,PIN.jobId,'Wrong pinned GitHub job ID');
 assert.equal(job.head_sha,PIN.sha,'Wrong GitHub candidate revision');
 assert.equal(job.status,'completed','Original history check not completed');
 assert.equal(job.conclusion,'success','Original history check not successful');
 assert.equal(job.app?.slug,'github-actions','Original history evidence is not GitHub Actions');
 const checked=verifyJobLog(log,labels);
 assert.equal(checked.verified_executions,167,'Original single-process TAP did not execute all tests');
 const normalized=log.split(/\r?\n/).map(x=>x.replace(/^\d{4}-\d\d-\d\dT[^ ]+Z /,'').replace(/\x1b\[[0-9;]*m/g,'').trim());
 assert.equal(normalized.filter(x=>x==='TAP version 13').length,1,'Missing or repeated original TAP header');
 assert.equal(normalized.filter(x=>x==='1..167').length,1,'Missing or repeated original single-process TAP plan');
 assert.ok(normalized.some(x=>/^\s*"unpartitioned_original_run_verified": true,?\s*$/.test(x)),
  'Original unpartitioned source-verifier attestation missing');
 assert.ok(normalized.some(x=>/^\s*"release_approved": false,?\s*$/.test(x)),
  'Original run must not authorize release');
 assert.ok(normalized.some(x=>x.includes('"original_source_sha256": "'+PIN.sourceSha256+'"')),
  'Logged original source hash not bound to expected immutable source');
 return {
  schema:'palaco.citadel.atelier.independent-unpartitioned-run-attestation/1',
  pinned_commit:PIN.sha,pinned_github_job_id:PIN.jobId,
  original_source_sha256:PIN.sourceSha256,
  original_executions:167,original_passes:167,
  ordered_test_names_sha256:checked.executed_test_names_sha256,
  github_action_success:true,unpartitioned_execution_reverified:true,
  go13:'DRAFT / HOLD / DENY',release_approved:false
 };
}
async function requestJson(apiPath,token){
 const response=await fetch('https://api.github.com/repos/'+REPO+'/'+apiPath,{
  headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json',
   'X-GitHub-Api-Version':'2022-11-28','User-Agent':'palaco-citadel-v7103-proof-audit'}
 });
 if(!response.ok)throw Error('GitHub read-only API refused evidence: HTTP '+response.status);
 return response.json();
}
async function main(){
 assert.equal(process.env.GITHUB_REPOSITORY,REPO,'Audit must run in original Citadel repository');
 const token=process.env.GITHUB_TOKEN;
 assert.ok(token,'Missing read-only GitHub token');
 const checks=await requestJson('commits/'+PIN.sha+'/check-runs?per_page=100',token);
 assert.ok(checks.total_count<100,'Unpaged or ambiguous check runs');
 const sourceFile=await requestJson('contents/atelier/github-checkpoint-attestation-witness-continuity.test.cjs?ref='+PIN.sha,token);
 assert.equal(sourceFile.encoding,'base64','Unexpected source evidence encoding');
 const pinnedBytes=Buffer.from(sourceFile.content.replace(/\s/g,''),'base64');
 assert.equal(hash(pinnedBytes),PIN.sourceSha256,'Pinned GitHub commit source is different');
 const log=await fetchVerifiedJobLog({repo:REPO,jobId:PIN.jobId,token});
 const receipt=verifyEvidence(checks.check_runs,log);
 process.stdout.write(JSON.stringify(receipt,null,2)+'\n');
}
if(require.main===module)main().catch(e=>{console.error('[HOLD/DENY] '+e.message);process.exitCode=1;});
module.exports={verifyEvidence,PIN};
