'use strict';
// Diagnostic preload only. No caching, no bypass and no verification result changes.
const Module=require('node:module');
const path=require('node:path');
const assert=require('node:assert/strict');
const TARGETS=Object.freeze({
 'github-attestation-witness-checkpoint-attestation-continuity.cjs':'verifyContinuity',
 'github-attestation-witness-checkpoint-attestation.cjs':'verifyCheckpointAttestation',
 'github-attestation-checkpoint-witness-continuity-checkpoint.cjs':'verifyWitnessContinuityCheckpoint',
 'github-attestation-checkpoint-witness-continuity.cjs':'verifyContinuity',
 'github-publication-attestation-continuity-checkpoint-witness.cjs':'verifyAttestationContinuityCheckpointWitness'
});
function createProfiler({clock=()=>process.hrtime.bigint(),emit=()=>{},intervalNs=5_000_000_000n}={}){
 const stats=new Map();let last=clock();
 function snapshot(){
  return [...stats.entries()].map(([name,s])=>({name,calls:s.calls,completed:s.completed,errors:s.errors,
   active:s.calls-s.completed-s.errors,inclusive_ms:Number(s.elapsed)/1e6}));
 }
 function publish(force=false){
  const now=clock();
  if(force||now-last>=intervalNs){last=now;try{emit(snapshot());}catch{/* diagnostics must not change verifier result */}}
 }
 function wrap(name,fn){
  assert.equal(typeof fn,'function');
  if(!stats.has(name))stats.set(name,{calls:0,completed:0,errors:0,elapsed:0n});
  const s=stats.get(name);
  return function(...args){
   const start=clock();s.calls++;publish();
   try{const result=Reflect.apply(fn,this,args);s.completed++;return result;}
   catch(e){s.errors++;throw e;}
   finally{s.elapsed+=clock()-start;publish();}
  };
 }
 return {wrap,snapshot,publish};
}
function install(){
 const root=__dirname,original=Module._extensions['.cjs']||Module._extensions['.js'];
 const profiler=createProfiler({emit:rows=>process.stderr.write('[proof-profile] '+JSON.stringify(rows)+'\n')});
 assert.equal(typeof original,'function','Missing standard CommonJS loader');
 Module._extensions['.cjs']=function(module,filename){
  const result=original(module,filename),name=path.basename(filename);
  if(path.dirname(filename)!==root||!Object.hasOwn(TARGETS,name))return result;
  const key=TARGETS[name],fn=module.exports[key];
  assert.equal(typeof fn,'function','Missing profiler target '+name);
  module.exports[key]=profiler.wrap(name+'#'+key,fn);
  return result;
 };
 process.on('exit',()=>profiler.publish(true));
 // Periodic reports occur at call boundaries even while the event loop is busy.
 // A killed process may not emit its final report.
 return profiler;
}
if(process.execArgv.some(x=>x.endsWith('github-proof-runtime-profile-v7155.cjs'))&&require.main!==module)install();
module.exports={TARGETS,createProfiler,install};
