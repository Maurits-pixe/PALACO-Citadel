'use strict';
const assert=require('node:assert/strict'),path=require('node:path');
const {spawnSync}=require('node:child_process');
const {encode}=require('./github-context-transport-v7167.cjs');
const {fingerprint}=require('./github-exact-dependency-v7163.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const WORKER=path.join(__dirname,'github-context-worker-v7167.cjs'),TIMEOUT_MS=20000,MAX_OUTPUT=65536;
function validateResponse(child,frame,output){
 assert.ok(!child.error&&child.status===0&&!child.signal,'Worker incomplete or failed');
 assert.ok(typeof child.stdout==='string'&&Buffer.byteLength(child.stdout)<=MAX_OUTPUT,'Worker output budget');
 assert.equal(child.stderr||'','','Unexpected worker diagnostics');
 const r=JSON.parse(child.stdout);
 assert.deepEqual(Object.keys(r).sort(),['schema','frame_sha256','input_sha256','output_sha256','outcomes','restored','all_expected','authorization','release_approved'].sort(),'Unexpected worker fields');
 assert.equal(r.schema,'palaco.citadel.cross-process-mutation/1');
 assert.equal(r.frame_sha256,frame.sha256);assert.equal(r.input_sha256,frame.input_sha256);assert.equal(r.output_sha256,output);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.equal(r.restored,true);assert.equal(r.all_expected,true);
 assert.deepEqual(r.outcomes,PROBES.map(p=>({name:p.name,outcome:'EXPECTED_REJECTION'})));
 return r;
}
function replay(frame,output){
 const env={PATH:process.env.PATH||'',LANG:'C',TZ:'UTC'};
 const child=spawnSync(process.execPath,['--max-old-space-size=256',WORKER,frame.sha256,output],
  {input:frame.bytes,encoding:'utf8',env,timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
 return validateResponse(child,frame,output);
}
function createObserver({emit=()=>{},worker=replay,limit=4,maxAttempts=16}={}){
 assert.ok(Number.isSafeInteger(limit)&&limit>=1&&limit<=4&&Number.isSafeInteger(maxAttempts)&&maxAttempts>=limit&&maxAttempts<=16,'Observer budget');
 const seen=new Set();let attempts=0,unsupported=0,originalFailures=0,contexts=0,matched=0,failed=0,repeated=0;
 function report(){return {schema:'palaco.citadel.cross-process-replay-observation/1',attempts,unsupported,original_failures:originalFailures,
  contexts,matched_contexts:matched,failed_contexts:failed,repeated,expected_rejections:matched*PROBES.length,
  same_process_shared_objects:false,independent_execution_authority_verified:false,full_history_verified:false,cache_safety_proven:false,
  authorization:'DENY',release_approved:false};}
 function publish(){try{emit(report());}catch{}}
 function wrap(fn){
  return function(...args){
   if(contexts>=limit||attempts>=maxAttempts)return Reflect.apply(fn,this,args);
   attempts++;let frame;
   try{frame=encode(args);}catch{unsupported++;publish();return Reflect.apply(fn,this,args);}
   if(seen.has(frame.input_sha256)){repeated++;publish();return Reflect.apply(fn,this,args);}
   let original;
   try{original=Reflect.apply(fn,this,args);}catch(e){originalFailures++;publish();throw e;}
   seen.add(frame.input_sha256);contexts++;
   try{
    assert.equal(fingerprint(args).sha256,frame.input_sha256,'Original input changed');
    assert.ok(original&&original.decision==='HOLD'&&original.publication==='DENY'&&original.release_approved===false,'Original not review-only');
    const output=fingerprint(original).sha256,r=worker(frame,output);
    // Revalidate even an injected diagnostic worker implementation.
    validateResponse({status:0,stdout:JSON.stringify(r),stderr:''},frame,output);matched++;
   }catch{failed++;}finally{publish();}
   return original;
  };
 }
 return {wrap,report};
}
module.exports={TIMEOUT_MS,MAX_OUTPUT,validateResponse,replay,createObserver};
