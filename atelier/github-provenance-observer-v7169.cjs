'use strict';
const assert=require('node:assert/strict'),path=require('node:path'),{spawnSync}=require('node:child_process');
const {buildManifest,validateClosure,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
const {measure,createLedger}=require('./github-execution-evidence-v7168.cjs');
const {createObserver,TIMEOUT_MS}=require('./github-cross-process-mutation-v7167.cjs');
const WORKER=path.join(__dirname,'github-provenance-worker-v7169.cjs'),MAX_OUTPUT=512*1024;
function accept(child,manifest,ledger,challenge){
 assert.ok(!child.error&&child.status===0&&!child.signal,'Worker incomplete or failed');
 assert.ok(typeof child.stdout==='string'&&Buffer.byteLength(child.stdout)<=MAX_OUTPUT,'Worker output budget');
 assert.equal(child.stderr||'','','Unexpected worker diagnostics');
 const e=JSON.parse(child.stdout);assert.deepEqual(e,envelopeFor(e.receipt,e.closure),'Execution envelope mismatch');
 const count=validateClosure(e.closure,manifest);ledger.append(e.receipt,challenge);
 return {result:e.receipt.result,count,evidence_sha256:e.evidence_sha256,loaded_sha256:e.closure.loaded_sha256};
}
function createProvenanceObserver({emit=()=>{},baseline=process.env.PALACO_PROVENANCE_BASELINE}={}){
 const manifest=buildManifest(baseline),ledger=createLedger(),closures=[];
 function report(){return {baseline:manifest.baseline,manifest_files:manifest.rows.length,manifest_sha256:manifest.manifest_sha256,
  execution_continuity:ledger.report(),closures:closures.map(x=>({...x})),external_witness_verified:false,
  runtime_binary_verified:false,complete_dynamic_dependency_coverage_verified:false,authorization:'DENY',release_approved:false};}
 function worker(frame,output){
  const before=measure(),challenge=ledger.challenge(frame,output,before.source_sha256);
  const env={PATH:process.env.PATH||'',LANG:'C',TZ:'UTC',PALACO_PROVENANCE_BASELINE:path.resolve(baseline)};
  const child=spawnSync(process.execPath,['--max-old-space-size=256',WORKER,JSON.stringify(challenge)],
   {input:frame.bytes,encoding:'utf8',env,timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
  assert.equal(measure().source_sha256,before.source_sha256,'Parent source changed');
  const r=accept(child,manifest,ledger,challenge);closures.push({count:r.count,evidence_sha256:r.evidence_sha256,loaded_sha256:r.loaded_sha256});return r.result;
 }
 const o=createObserver({worker,emit:r=>emit({...r,provenance:report()})});
 return {wrap:o.wrap,report:()=>({...o.report(),provenance:report()})};
}
module.exports={accept,createProvenanceObserver};
