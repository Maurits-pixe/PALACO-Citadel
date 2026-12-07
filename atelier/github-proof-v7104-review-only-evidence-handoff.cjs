'use strict';
// v7.104 — review-only evidence handoff, NEVER an authority or release token.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {PIN}=require('./github-proof-v7103-unsharded-run-provenance.cjs');
const {fetchVerifiedJobLog}=require('./github-proof-v796-job-log-attestation.cjs');
const REPO='Maurits-pixe/PALACO-Citadel';
const AUDIT=Object.freeze({
 sha:'62b64d77a6319c01bb3d1c30633a65854b19a9c6',
 id:146705879604,
 name:'Independent pinned 167-case unsharded proof attestation'
});
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
function exactCheck(checks,{sha:commit,id,name}){
 assert.ok(Array.isArray(checks)&&checks.length>0&&checks.length<100,'Unbounded or missing GitHub checks');
 const matching=checks.filter(check=>check.name===name);
 assert.equal(matching.length,1,'Missing or ambiguous GitHub evidence check');
 const job=matching[0];
 assert.equal(job.id,id,'Evidence job ID mismatch');
 assert.equal(job.head_sha,commit,'Evidence commit mismatch');
 assert.equal(job.status,'completed','Evidence check incomplete');
 assert.equal(job.conclusion,'success','Evidence check did not succeed');
 assert.equal(job.app?.slug,'github-actions','Non GitHub-Actions check rejected');
 return job;
}
function attest({originalChecks,independentChecks,independentLog}){
 exactCheck(originalChecks,{sha:PIN.sha,id:PIN.jobId,name:PIN.checkName});
 exactCheck(independentChecks,AUDIT);
 assert.equal(typeof independentLog,'string','Independent audit log required');
 assert.ok(independentLog.length>0&&Buffer.byteLength(independentLog)<=2*1024*1024,'Missing or oversized audit log');
 const clean=independentLog.split(/\r?\n/).map(x=>x.replace(/^\d{4}-\d\d-\d\dT[^ ]+Z /,'').replace(/\x1b\[[0-9;]*m/g,'').trim());
 const markers=new Map([
  ['pinned_github_job_id',String(PIN.jobId)],
  ['pinned_commit',PIN.sha],
  ['original_source_sha256',PIN.sourceSha256],
  ['original_executions','167'],
  ['original_passes','167'],
  ['unpartitioned_execution_reverified','true'],
  ['release_approved','false'],
  ['go13','DRAFT / HOLD / DENY']
 ]);
 for(const [key,value] of markers){
  const found=clean.filter(line=>{
   const match=new RegExp('^"'+key+'":\\s*(.+?)(?:,)?$').exec(line);
   if(!match)return false;
   let decoded;try{decoded=JSON.parse(match[1]);}catch{return false;}
   return String(decoded)===value;
  });
  assert.equal(found.length,1,'Expected exactly one independent attestation marker '+key);
 }
 const payload=Object.freeze({
  schema:'palaco.citadel.atelier.review-only-proof-handoff/1',
  original_commit:PIN.sha,original_job_id:PIN.jobId,
  independent_audit_commit:AUDIT.sha,independent_audit_job_id:AUDIT.id,
  original_source_sha256:PIN.sourceSha256,
  independent_log_sha256:sha(independentLog),
  verified_original_case_count:167,
  evidence_purpose:'INDEPENDENT_REVIEW_ONLY',
  authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'
 });
 const serialized=JSON.stringify(payload);
 return {...payload,receipt_sha256:sha(serialized)};
}
async function requestChecks(commit,token){
 const response=await fetch('https://api.github.com/repos/'+REPO+'/commits/'+commit+'/check-runs?per_page=100',{
  headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json',
    'X-GitHub-Api-Version':'2022-11-28','User-Agent':'palaco-citadel-v7104-review-handoff'}
 });
 if(!response.ok)throw Error('Read-only GitHub check query failed HTTP '+response.status);
 const value=await response.json();
 assert.ok(value.total_count<100,'Unpaged GitHub evidence checks');
 return value.check_runs;
}
async function main(){
 assert.equal(process.env.GITHUB_REPOSITORY,REPO,'Unexpected repository');
 const token=process.env.GITHUB_TOKEN;
 assert.ok(token,'Missing read-only GitHub token');
 const originalChecks=await requestChecks(PIN.sha,token);
 const independentChecks=await requestChecks(AUDIT.sha,token);
 const independentLog=await fetchVerifiedJobLog({repo:REPO,jobId:AUDIT.id,token});
 const receipt=attest({originalChecks,independentChecks,independentLog});
 process.stdout.write(JSON.stringify(receipt,null,2)+'\n');
}
if(require.main===module)main().catch(e=>{console.error('[HOLD/DENY] '+e.message);process.exitCode=1;});
module.exports={attest,exactCheck,PIN,AUDIT};
