'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {benchmark,ROUNDS}=require('./github-historical-workload-benchmark-v7158.cjs');
const {createExperiment}=require('./github-ed25519-primitive-experiment-v7156.cjs');
const {MAX_SAMPLES,createCapture}=require('./github-historical-differential-v7157.cjs');
function sample(){
 const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519'),message=Buffer.from('PALACO benchmark');
 return {der:publicKey.export({format:'der',type:'spki'}),message,signature:crypto.sign(null,message,privateKey),expected:true};
}
test('v7.158 measures equal results and repeated tuple reduction without approving optimization',()=>{
 const s=sample(),r=benchmark([s,s,s,s]);
 assert.equal(r.rounds,5);assert.equal(r.experimental_native_calls_per_round,1);assert.equal(r.hits_per_round,3);
 assert.equal(r.native_round_ns.length,ROUNDS);assert.equal(r.experimental_round_ns.length,ROUNDS);
 assert.ok(r.native_median_ns>0&&r.experimental_median_ns>0&&Number.isFinite(r.primitive_speedup_ratio));
 assert.equal(r.optimization_approved,false);assert.equal(r.authorization,'DENY');assert.equal(r.production_speedup_verified,false);
});
test('v7.158 verifies negative outcomes in all rounds without caching them',()=>{
 const s=sample(),bad={...s,signature:Buffer.from(s.signature),expected:false};bad.signature[0]^=1;
 const r=benchmark([s,s,bad,bad]);assert.equal(r.negative,2);assert.equal(r.positive_only_corpus,false);
 assert.equal(r.experimental_native_calls_per_round,3);assert.equal(r.hits_per_round,1);
});
test('v7.158 rejects observed outcome divergence',()=>{
 assert.throws(()=>benchmark([{...sample(),expected:false}]),/diverges/);
});
test('v7.158 rejects experimental divergence and closes scope',()=>{
 let closed=false;
 assert.throws(()=>benchmark([sample()],{factory:()=>({verify:()=>false,close:()=>{closed=true;}})}),/diverges/);
 assert.equal(closed,true);
});
test('v7.158 requires a fresh scope for every experimental round and warmup',()=>{
 let opened=0,closed=0;
 const factory=()=>{opened++;const s=createExperiment();return {...s,close:()=>{closed++;s.close();}};};
 benchmark([sample()],{factory});assert.equal(opened,ROUNDS+1);assert.equal(closed,opened);
});
test('v7.158 rejects unbounded or empty benchmark input',()=>{
 assert.throws(()=>benchmark([]),/Bounded nonempty/);assert.throws(()=>benchmark(Array(MAX_SAMPLES+1).fill(sample())),/Bounded nonempty/);
});
test('v7.158 rejects malformed signature and invalid clock',()=>{
 assert.throws(()=>benchmark([{...sample(),signature:Buffer.alloc(63)}]),/Invalid benchmark sample/);
 assert.throws(()=>benchmark([sample()],{clock:()=>0n}),/Invalid benchmark duration/);
});
test('v7.158 aggregate report excludes original material and makes no full history claim',()=>{
 const s=sample(),r=benchmark([s]);const text=JSON.stringify(r);
 assert.ok(!text.includes(s.message.toString())&&!text.includes(s.signature.toString('base64')));
 assert.equal(r.full_history_verified,false);assert.equal(r.independent_review_required,true);assert.equal(r.release_approved,false);
});
test('v7.158 capture hook receives bounded copied corpus only once after differential check',()=>{
 const s=sample(),key=crypto.createPublicKey({key:s.der,format:'der',type:'spki'});let calls=0;
 const c=createCapture({maxSamples:2,onCorpus:samples=>{calls++;assert.equal(samples.length,2);assert.equal(benchmark(samples).samples,2);}});
 c.verify(null,s.message,key,s.signature);c.verify(null,s.message,key,s.signature);c.finalize();
 assert.equal(calls,1);assert.equal(c.status().buffered_samples,0);
});
