'use strict';
// v7.95 — read-only CI evidence collector; FAIL-CLOSED if any pinned job is not PASS.
// Stage-scoped PASS is NOT proof that a single unified 167-case run passed.
const fs=require('node:fs');
const {fetchVerifiedJobLog,verifyJobLog}=require('./github-proof-v796-job-log-attestation.cjs');
const path=require('node:path');
const crypto=require('node:crypto');
const assert=require('node:assert/strict');
const entries=Object.freeze([
  {
    "stages": [
      "original"
    ],
    "sha": "0bfd4f7496b7ea2dcbe52f7f74d5085639963185",
    "job": "Exactly six original baseline proofs (source-sliced)",
    "count": 6
  },
  {
    "stages": [
      46
    ],
    "sha": "b754b4885427675d2631c3e1ae543d34f021fa49",
    "job": "Early historical proof regression v7.46 (bounded)",
    "count": 5
  },
  {
    "stages": [
      47,
      48,
      49,
      50,
      51,
      52,
      53,
      54,
      55,
      56
    ],
    "sha": "29e47885605e8f87f5455b1827b84d26738bda58",
    "job": "51 original intermediate proof regressions v7.47-v7.56",
    "count": 51
  },
  {
    "stages": [
      57
    ],
    "sha": "4a7a75e9ce29d0c940f82f05a5291dd6b43f9b74",
    "job": "Original historical signed-proof v7.57 (bounded)",
    "count": 5
  },
  {
    "stages": [
      58,
      59,
      60,
      61,
      62
    ],
    "sha": "1fe565d2cab07cfe3176d21b1657ccf703d72fae",
    "job": "25 original middle proof regressions v7.58-v7.62",
    "count": 25
  },
  {
    "stages": [
      63
    ],
    "sha": "4a7a75e9ce29d0c940f82f05a5291dd6b43f9b74",
    "job": "Original historical signed-proof v7.63 (bounded)",
    "count": 5
  },
  {
    "stages": [
      64
    ],
    "sha": "683016d92c46ec377668adeb56dd53fb3071f976",
    "job": "Five original signed-history proofs v7.64",
    "count": 5
  },
  {
    "stages": [
      65
    ],
    "sha": "683016d92c46ec377668adeb56dd53fb3071f976",
    "job": "Five original signed-history proofs v7.65",
    "count": 5
  },
  {
    "stages": [
      67
    ],
    "sha": "683016d92c46ec377668adeb56dd53fb3071f976",
    "job": "Five original signed-history proofs v7.67",
    "count": 5
  },
  {
    "stages": [
      68
    ],
    "sha": "683016d92c46ec377668adeb56dd53fb3071f976",
    "job": "Five original signed-history proofs v7.68",
    "count": 5
  },
  {
    "stages": [
      66
    ],
    "sha": "7b9a41466303593671984007cf4d51d55af41dbe",
    "job": "Staged original proof v7.66",
    "count": 5
  },
  {
    "stages": [
      69
    ],
    "sha": "7b9a41466303593671984007cf4d51d55af41dbe",
    "job": "Staged original proof v7.69",
    "count": 5
  },
  {
    "stages": [
      70
    ],
    "sha": "1954aaaabb1f0dc128cdb7075eadae0c3cf66138",
    "job": "Five original historical proofs v7.70",
    "count": 5
  },
  {
    "stages": [
      71
    ],
    "sha": "1954aaaabb1f0dc128cdb7075eadae0c3cf66138",
    "job": "Five original historical proofs v7.71",
    "count": 5
  },
  {
    "stages": [
      73
    ],
    "sha": "1954aaaabb1f0dc128cdb7075eadae0c3cf66138",
    "job": "Five original historical proofs v7.73",
    "count": 5
  },
  {
    "stages": [
      74
    ],
    "sha": "1954aaaabb1f0dc128cdb7075eadae0c3cf66138",
    "job": "Five original historical proofs v7.74",
    "count": 5
  },
  {
    "stages": [
      72
    ],
    "sha": "e44e4e05217759b56df074e2cf67567555997309",
    "job": "Staged original proof v7.72",
    "count": 5
  },
  {
    "stages": [
      75
    ],
    "caseIndex": 1,
    "sha": "6735d5e212b300111310e86900744f5ac38d67d5",
    "job": "Original v7.75 proof case 1 of 5",
    "count": 1
  },
  {
    "stages": [
      75
    ],
    "caseIndex": 2,
    "sha": "6735d5e212b300111310e86900744f5ac38d67d5",
    "job": "Original v7.75 proof case 2 of 5",
    "count": 1
  },
  {
    "stages": [
      75
    ],
    "caseIndex": 3,
    "sha": "6735d5e212b300111310e86900744f5ac38d67d5",
    "job": "Original v7.75 proof case 3 of 5",
    "count": 1
  },
  {
    "stages": [
      75
    ],
    "caseIndex": 4,
    "sha": "6735d5e212b300111310e86900744f5ac38d67d5",
    "job": "Original v7.75 proof case 4 of 5",
    "count": 1
  },
  {
    "stages": [
      75
    ],
    "caseIndex": 5,
    "sha": "6735d5e212b300111310e86900744f5ac38d67d5",
    "job": "Original v7.75 proof case 5 of 5",
    "count": 1
  },
  {
    "stages": [
      76
    ],
    "sha": "ebeef0907f4e3eeb49aea65a49135ff0acffef34",
    "job": "Original v7.76 signed checkpoint proof (bounded)",
    "count": 5
  },
  {
    "stages": [
      77
    ],
    "sha": "86096818d35894ad22798570da872a7e3efc3c08",
    "job": "Five original v7.77 witness proofs (bounded)",
    "count": 5
  }
]);
const repo='Maurits-pixe/PALACO-Citadel';
const token=process.env.GITHUB_TOKEN;
if(!token)throw Error('Missing CI read-only GITHUB_TOKEN: evidence gate HOLD');
const original=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const sourceHash=crypto.createHash('sha256').update(original).digest('hex');
const allNames=[...original.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
assert.equal(allNames.length,167,'Original source must register exactly 167 proof cases');
assert.equal(new Set(allNames).size,167,'Original proof case labels must be unique');
const testByStage=new Map();
for(const name of allNames){
 const version=/^v7\.(\d+) /.exec(name);
 const stage=version?Number(version[1]):'original';
 if(!testByStage.has(stage))testByStage.set(stage,[]);
 testByStage.get(stage).push(name);
}
const covered=new Set();
for(const entry of entries){
 assert.match(entry.sha,/^[0-9a-f]{40}$/,'Pinned evidence commit SHA must be complete');
 assert.ok(entry.stages.length>0,'Missing stage');
 let selected=[];
 for(const stage of entry.stages){
  const names=testByStage.get(stage);
  assert.ok(names,'Unknown selected original source stage '+stage);
  selected.push(...(entry.caseIndex===undefined?names:[names[entry.caseIndex-1]]));
 }
 assert.equal(selected.length,entry.count,'Evidence scope count drift: '+entry.job);
 for(const name of selected){
  assert.ok(name,'Missing selected original test');
  assert.ok(!covered.has(name),'Overlapping evidence selection: '+name);
  covered.add(name);
 }
}
assert.equal(covered.size,167,'Original historical test evidence mapping is incomplete');
for(const name of allNames)assert.ok(covered.has(name),'Missing historical proof coverage: '+name);
const shaCache=new Map();
async function request(apiPath){
 const response=await fetch('https://api.github.com/repos/'+repo+'/'+apiPath,{
  headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json',
   'X-GitHub-Api-Version':'2022-11-28','User-Agent':'palaco-citadel-v795-hold-only-audit'}
 });
 if(!response.ok)throw Error('GitHub API response '+response.status+' for '+apiPath);
 return response.json();
}
async function inspectCommit(sha){
 if(shaCache.has(sha))return shaCache.get(sha);
 const runChecks=await request('commits/'+sha+'/check-runs?per_page=100');
 assert.ok(Array.isArray(runChecks.check_runs),'Missing GitHub check results for '+sha);
 assert.ok(runChecks.check_runs.length<100,'Unpaged check results prohibited');
 const file=await request('contents/atelier/github-checkpoint-attestation-witness-continuity.test.cjs?ref='+sha);
 assert.equal(file.encoding,'base64','Unexpected GitHub proof source representation');
 const bytes=Buffer.from(file.content.replace(/\s/g,''),'base64');
 const fingerprint=crypto.createHash('sha256').update(bytes).digest('hex');
 assert.equal(fingerprint,sourceHash,'Original signed-proof source differs on pinned CI SHA '+sha);
 const data=runChecks.check_runs;
 shaCache.set(sha,data);
 return data;
}
(async()=>{
 const validated=[];
 for(const entry of entries){
  const checks=await inspectCommit(entry.sha);
  const matching=checks.filter(c=>c.name===entry.job);
  assert.equal(matching.length,1,'Missing/ambiguous pinned GitHub check: '+entry.job);
  const run=matching[0];
  assert.equal(run.head_sha,entry.sha,'GitHub check head SHA mismatch: '+entry.job);
  assert.equal(run.status,'completed','Incomplete check: '+entry.job);
  assert.equal(run.conclusion,'success','Non-PASS check: '+entry.job);
  assert.equal(run.app?.slug,'github-actions','Non-GitHub-Actions check origin: '+entry.job);
  const exactNames=entry.stages.flatMap(stage=>{
   const full=testByStage.get(stage);
   return entry.caseIndex===undefined?full:[full[entry.caseIndex-1]];
  });
  const executionLog=await fetchVerifiedJobLog({repo,jobId:run.id,token});
  const proof=verifyJobLog(executionLog,exactNames);
  validated.push({job:entry.job,commit:entry.sha,check_id:run.id,
   declared_original_cases:entry.count,executed_original_cases:proof.verified_executions,
   executed_test_names_sha256:proof.executed_test_names_sha256,conclusion:'success'});
 }
 process.stdout.write(JSON.stringify({
  schema:'palaco.citadel.atelier.staged-proof-coverage-evidence/1',
  original_source_sha256:sourceHash,
  registered_original_cases:167,selected_case_coverage:covered.size,
  validated_independent_ci_jobs:validated.length,
  separately_scoped_execution_evidence:true,
  exact_job_execution_logs_attested:true,
  unified_full_history_run_verified:false,
  release_approved:false,go13:'DRAFT / HOLD / DENY',checks:validated
 },null,2)+'\n');
})().catch(err=>{console.error('[HOLD/DENY] '+err.message);process.exitCode=1;});
