'use strict';
// v7.96: independently bind GitHub Actions *job output* to expected exact original tests.
// Never treats successful check status alone as proof that any test ran.
const assert=require('node:assert/strict');
const MAX_LOG_BYTES=2*1024*1024;
function extractExecution(log){
 assert.equal(typeof log,'string','Expected textual GitHub Actions log');
 assert.ok(Buffer.byteLength(log,'utf8')>0&&Buffer.byteLength(log,'utf8')<=MAX_LOG_BYTES,'Log absent or exceeds byte limit');
 const executed=[];
 const summaries={};
 for(const raw of log.split(/\r?\n/)){
  const line=raw.replace(/^\d{4}-\d\d-\d\dT[^ ]+Z /,'').replace(/\x1b\[[0-9;]*m/g,'').trim();
  let hit=/^✔ (.+) \([\d.]+ms\)$/.exec(line);
  if(hit){executed.push(hit[1]);continue;}
  hit=/^ok \d+ - (.+)$/.exec(line);
  if(hit){executed.push(hit[1]);continue;}
  hit=/^(?:ℹ |# )(tests|pass|fail|skipped) (\d+)$/.exec(line);
  if(hit)summaries[hit[1]]=Number(hit[2]);
 }
 return {executed,summaries};
}
function verifyJobLog(log,expected){
 assert.ok(Array.isArray(expected)&&expected.length>0&&expected.length<=167,'Expected nonempty bounded original labels');
 assert.equal(new Set(expected).size,expected.length,'Duplicated expected original test label');
 const {executed,summaries}=extractExecution(log);
 assert.deepEqual(executed,expected,'Executed original test names/order differ from pinned source');
 assert.deepEqual({
  tests:summaries.tests,pass:summaries.pass,fail:summaries.fail,skipped:summaries.skipped
 },{tests:expected.length,pass:expected.length,fail:0,skipped:0},
 'Actual test execution counts differ from expected source scope');
 return {verified_executions:executed.length,executed_test_names_sha256:require('node:crypto').createHash('sha256').update(JSON.stringify(executed)).digest('hex')};
}
async function fetchVerifiedJobLog({repo,jobId,token,request=fetch}){
 assert.match(repo,/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/,'Invalid GitHub repository');
 assert.ok(Number.isSafeInteger(jobId)&&jobId>0,'Invalid GitHub Actions job ID');
 assert.ok(typeof token==='string'&&token.length>0,'No read-only GitHub token');
 const response=await request('https://api.github.com/repos/'+repo+'/actions/jobs/'+jobId+'/logs',{
  headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json',
   'X-GitHub-Api-Version':'2022-11-28','User-Agent':'palaco-citadel-v796-execution-attestation'},
  redirect:'follow'
 });
 if(!response.ok)throw Error('GitHub job log unavailable: HTTP '+response.status+' for job '+jobId);
 const declared=Number(response.headers.get('content-length'));
 if(Number.isFinite(declared)&&declared>MAX_LOG_BYTES)throw Error('GitHub job log exceeds bounded size');
 const body=await response.text();
 if(Buffer.byteLength(body,'utf8')>MAX_LOG_BYTES)throw Error('GitHub job log exceeded bounded size');
 return body;
}
module.exports={extractExecution,verifyJobLog,fetchVerifiedJobLog};
