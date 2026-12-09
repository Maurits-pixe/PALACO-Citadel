'use strict';
// v7.158: bounded diagnostic benchmark; not a production verification path.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {createCapture,MAX_SAMPLES,MAX_CAPTURE_BYTES}=require('./github-historical-differential-v7157.cjs');
const {createExperiment,MAX_MESSAGE_BYTES}=require('./github-ed25519-primitive-experiment-v7156.cjs');
const ROUNDS=5;
const ordinary=b=>Buffer.isBuffer(b)&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype;
function prepare(samples){
 assert.ok(Array.isArray(samples)&&samples.length>0&&samples.length<=MAX_SAMPLES,'Bounded nonempty benchmark corpus required');
 let bytes=0;
 const prepared=samples.map(s=>{
  assert.ok(ordinary(s.der)&&s.der.length>0&&s.der.length<=256&&ordinary(s.message)&&s.message.length<=MAX_MESSAGE_BYTES&&ordinary(s.signature)&&s.signature.length===64&&typeof s.expected==='boolean','Invalid benchmark sample');
  bytes+=s.der.length+s.message.length+s.signature.length;
  assert.ok(bytes<=MAX_CAPTURE_BYTES,'Benchmark corpus byte budget exceeded');
  const publicKey=crypto.createPublicKey({key:Buffer.from(s.der),format:'der',type:'spki'});
  assert.equal(publicKey.asymmetricKeyType,'ed25519','Ed25519 benchmark key required');
  return {publicKey,message:Buffer.from(s.message),signature:Buffer.from(s.signature),expected:s.expected};
 });
 return {prepared,bytes};
}
function median(values){return [...values].sort((a,b)=>a-b)[Math.floor(values.length/2)];}
function benchmark(samples,{native=crypto.verify,factory=createExperiment,clock=()=>process.hrtime.bigint()}={}){
 const {prepared,bytes}=prepare(samples);
 function run(mode){
  const scope=mode==='experimental'?factory():null;
  const start=clock();
  try{
   for(const s of prepared){
    const actual=scope?scope.verify(s):native(null,s.message,s.publicKey,s.signature);
    assert.equal(actual,s.expected,'Benchmark result diverges from original observed outcome');
   }
   const elapsed=clock()-start;
   assert.ok(typeof elapsed==='bigint'&&elapsed>0n&&elapsed<=BigInt(Number.MAX_SAFE_INTEGER),'Invalid benchmark duration');
   const stats=scope?scope.stats():{calls:prepared.length,native_calls:prepared.length,hits:0,entries:0,estimated_tuple_bytes:0};
   assert.equal(stats.calls,prepared.length,'Incomplete benchmark replay');
   assert.equal(stats.native_calls+stats.hits,prepared.length,'Inconsistent benchmark counters');
   return {ns:Number(elapsed),native_calls:stats.native_calls,hits:stats.hits,entries:stats.entries,estimated_tuple_bytes:stats.estimated_tuple_bytes};
  }finally{if(scope)scope.close();}
 }
 // Both arms reuse the same prepared KeyObjects; warm up separately.
 run('native');run('experimental');
 const baseline=[],experiment=[];
 for(let i=0;i<ROUNDS;i++){
  if(i%2===0){baseline.push(run('native'));experiment.push(run('experimental'));}
  else{experiment.push(run('experimental'));baseline.push(run('native'));}
 }
 const nativeMedian=median(baseline.map(r=>r.ns)),experimentalMedian=median(experiment.map(r=>r.ns));
 const nativeCalls=experiment[0].native_calls,hits=experiment[0].hits;
 assert.ok(experiment.every(r=>r.native_calls===nativeCalls&&r.hits===hits),'Unstable operation counts across rounds');
 const positive=prepared.filter(s=>s.expected).length;
 return Object.freeze({schema:'palaco.citadel.historical-workload-benchmark/1',samples:prepared.length,
  positive,negative:prepared.length-positive,corpus_bytes:bytes,rounds:ROUNDS,
  native_median_ns:nativeMedian,experimental_median_ns:experimentalMedian,
  native_round_ns:baseline.map(r=>r.ns),experimental_round_ns:experiment.map(r=>r.ns),
  native_calls_per_round:prepared.length,experimental_native_calls_per_round:nativeCalls,hits_per_round:hits,
  estimated_tuple_bytes:Math.max(...experiment.map(r=>r.estimated_tuple_bytes)),
  all_sample_results_equal:true,primitive_speedup_ratio:nativeMedian/experimentalMedian,
  positive_only_corpus:positive===prepared.length,full_history_verified:false,
  production_speedup_verified:false,independent_review_required:true,optimization_approved:false,
  authorization:'DENY',release_approved:false});
}
function install(){
 const original=crypto.verify;
 const capture=createCapture({native:original,emit:r=>process.stderr.write('[historical-differential] '+JSON.stringify(r)+'\n'),
  onCorpus:samples=>{const report=benchmark(samples,{native:original});process.stderr.write('[historical-benchmark] '+JSON.stringify(report)+'\n');}});
 crypto.verify=capture.verify;
 process.on('exit',()=>capture.finalize());
 return capture;
}
if(process.execArgv.some(x=>x.endsWith('github-historical-workload-benchmark-v7158.cjs'))&&require.main!==module)install();
module.exports={ROUNDS,prepare,benchmark,install};
