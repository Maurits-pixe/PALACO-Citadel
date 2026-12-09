'use strict';
const assert=require('node:assert/strict'),path=require('node:path');
const {spawnSync}=require('node:child_process');
const {measure,createLedger}=require('./github-execution-evidence-v7168.cjs');
const {createObserver,TIMEOUT_MS,MAX_OUTPUT}=require('./github-cross-process-mutation-v7167.cjs');
const WORKER=path.join(__dirname,'github-execution-worker-v7168.cjs');
function accept(child,ledger,challenge){
 assert.ok(!child.error&&child.status===0&&!child.signal,'Worker incomplete or failed');
 assert.ok(typeof child.stdout==='string'&&Buffer.byteLength(child.stdout)<=MAX_OUTPUT,'Worker output budget');
 assert.equal(child.stderr||'','','Unexpected worker diagnostics');
 const receipt=JSON.parse(child.stdout);ledger.append(receipt,challenge);return receipt.result;
}
function createExecutionObserver({emit=()=>{}}={}){
 const ledger=createLedger();
 function worker(frame,output){
  const before=measure(),challenge=ledger.challenge(frame,output,before.source_sha256);
  const env={PATH:process.env.PATH||'',LANG:'C',TZ:'UTC'};
  const child=spawnSync(process.execPath,['--max-old-space-size=256',WORKER,JSON.stringify(challenge)],
   {input:frame.bytes,encoding:'utf8',env,timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
  assert.equal(measure().source_sha256,before.source_sha256,'Parent source changed');
  return accept(child,ledger,challenge);
 }
 const observer=createObserver({worker,emit:r=>emit({...r,execution_continuity:ledger.report()})});
 return {wrap:observer.wrap,report:()=>({...observer.report(),execution_continuity:ledger.report()})};
}
module.exports={accept,createExecutionObserver};
