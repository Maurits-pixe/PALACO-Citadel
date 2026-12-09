'use strict';
const assert=require('node:assert/strict'),path=require('node:path'),{spawnSync}=require('node:child_process');
const {buildManifest}=require('./github-dependency-provenance-v7169.cjs');
const {measure,createLedger}=require('./github-execution-evidence-v7168.cjs');
const {createObserver,TIMEOUT_MS}=require('./github-cross-process-mutation-v7167.cjs');
const {measureRuntime,validateEvidence}=require('./github-runtime-witness-v7170.cjs');
const WORKER=path.join(__dirname,'github-runtime-worker-v7170.cjs'),MAX_OUTPUT=512*1024;
function accept(child,{manifest,ledger,challenge,runtime}){
 assert.ok(!child.error&&child.status===0&&!child.signal,'Worker incomplete or failed');
 assert.ok(typeof child.stdout==='string'&&Buffer.byteLength(child.stdout)<=MAX_OUTPUT,'Worker output budget');
 assert.equal(child.stderr||'','','Unexpected worker diagnostics');
 const e=JSON.parse(child.stdout),count=validateEvidence(e,{expectedChallenge:challenge,manifest,expectedRuntime:runtime});
 ledger.append(e.dependency_evidence.receipt,challenge);
 return {result:e.dependency_evidence.receipt.result,count,evidence_sha256:e.evidence_sha256};
}
function createRuntimeObserver({emit=()=>{},baseline=process.env.PALACO_PROVENANCE_BASELINE}={}){
 const manifest=buildManifest(baseline),ledger=createLedger(),runtime=measureRuntime(),entries=[];
 function report(){return {manifest_files:manifest.rows.length,runtime,execution_continuity:ledger.report(),
  entries:entries.map(x=>({...x})),external_runtime_anchor_verified:false,external_witnesses_verified:0,
  actual_runtime_execution_verified:false,authorization:'DENY',release_approved:false};}
 function worker(frame,output){
  assert.deepEqual(measureRuntime(),runtime,'Parent runtime changed before execution');
  const before=measure(),challenge=ledger.challenge(frame,output,before.source_sha256);
  const env={PATH:process.env.PATH||'',LANG:'C',TZ:'UTC',PALACO_PROVENANCE_BASELINE:path.resolve(baseline)};
  const child=spawnSync(process.execPath,['--max-old-space-size=256',WORKER,JSON.stringify({challenge,runtime})],
   {input:frame.bytes,encoding:'utf8',env,timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
  assert.deepEqual(measureRuntime(),runtime,'Parent runtime changed after execution');
  assert.equal(measure().source_sha256,before.source_sha256,'Parent source changed');
  const r=accept(child,{manifest,ledger,challenge,runtime});
  entries.push({loaded_dependencies:r.count,evidence_sha256:r.evidence_sha256});return r.result;
 }
 const o=createObserver({worker,emit:r=>emit({...r,runtime_evidence:report()})});
 return {wrap:o.wrap,report:()=>({...o.report(),runtime_evidence:report()})};
}
module.exports={accept,createRuntimeObserver};
