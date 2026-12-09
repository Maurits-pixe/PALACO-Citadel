'use strict';
// v7.157: diagnostic-only exact historical primitive corpus. Never replaces a
// native verification result; never exports key/message/signature material.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {createExperiment,MAX_MESSAGE_BYTES}=require('./github-ed25519-primitive-experiment-v7156.cjs');
const MAX_SAMPLES=128,MAX_CAPTURE_BYTES=2*1024*1024;
const ordinary=b=>Buffer.isBuffer(b)&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype;
function eligible(args,result){
 const [alg,msg,key,sig]=args;
 return args.length===4&&alg===null&&typeof result==='boolean'&&ordinary(msg)&&msg.length<=MAX_MESSAGE_BYTES&&
 ordinary(sig)&&sig.length===64&&key instanceof crypto.KeyObject&&key.type==='public'&&key.asymmetricKeyType==='ed25519';
}
function replay(samples,{native=crypto.verify,factory=createExperiment}={}){
 assert.ok(Array.isArray(samples)&&samples.length>0&&samples.length<=MAX_SAMPLES,'Bounded nonempty differential corpus required');
 const scope=factory();let total=0,positive=0,negative=0;
 try{
  for(const sample of samples){
   const {der,message,signature,expected}=sample;
   assert.ok(ordinary(der)&&der.length>0&&der.length<=256&&ordinary(message)&&message.length<=MAX_MESSAGE_BYTES&&ordinary(signature)&&signature.length===64&&typeof expected==='boolean','Invalid differential sample');
   total+=der.length+message.length+signature.length;
   assert.ok(total<=MAX_CAPTURE_BYTES,'Differential corpus byte budget exceeded');
   const publicKey=crypto.createPublicKey({key:der,format:'der',type:'spki'});
   assert.equal(publicKey.asymmetricKeyType,'ed25519','Ed25519 corpus key required');
   const reference=native(null,message,publicKey,signature);
   assert.equal(reference,expected,'Native replay contradicts original observed result');
   assert.equal(scope.verify({publicKey,message,signature}),reference,'Experimental replay differs from native result');
   if(reference)positive++;else negative++;
  }
  const s=scope.stats();
  assert.equal(s.calls,samples.length,'Incomplete differential execution');
  return Object.freeze({schema:'palaco.citadel.historical-primitive-differential/1',
   samples:samples.length,positive,negative,corpus_bytes:total,reference_native_calls:samples.length,
   experimental_native_calls:s.native_calls,experimental_hits:s.hits,all_sample_results_equal:true,
   full_history_verified:false,production_speedup_verified:false,authorization:'DENY',release_approved:false});
 }finally{scope.close();}
}
function createCapture({native=crypto.verify,emit=()=>{},maxSamples=MAX_SAMPLES,maxBytes=MAX_CAPTURE_BYTES,factory=createExperiment,onCorpus=()=>{}}={}){
 assert.ok(Number.isSafeInteger(maxSamples)&&maxSamples>=1&&maxSamples<=MAX_SAMPLES,'Invalid sample cap');
 assert.ok(Number.isSafeInteger(maxBytes)&&maxBytes>=1&&maxBytes<=MAX_CAPTURE_BYTES,'Invalid capture byte cap');
 let samples=[],bytes=0,finished=false,replaying=false,report=null;
 function finalize(){
  if(finished)return report;
  finished=true;
  const corpus=samples;samples=[];bytes=0;
  if(!corpus.length)return null;
  replaying=true;
  try{report=replay(corpus,{native,factory});emit(report);onCorpus(corpus);return report;}
  finally{replaying=false;}
 }
 function verify(...args){
  // Always execute the original primitive, even when the capture is full.
  const result=Reflect.apply(native,this,args);
  if(finished||replaying||!eligible(args,result))return result;
  const [,message,key,signature]=args,der=key.export({format:'der',type:'spki'});
  const cost=der.length+message.length+signature.length;
  if(der.length>256||bytes+cost>maxBytes){finalize();return result;}
  samples.push({der:Buffer.from(der),message:Buffer.from(message),signature:Buffer.from(signature),expected:result});
  bytes+=cost;
  if(samples.length===maxSamples)finalize();
  return result;
 }
 return Object.freeze({verify,finalize,status:()=>Object.freeze({finished,buffered_samples:samples.length,buffered_bytes:bytes})});
}
function install(){
 const original=crypto.verify;
 const capture=createCapture({native:original,emit:r=>process.stderr.write('[historical-differential] '+JSON.stringify(r)+'\n')});
 crypto.verify=capture.verify;
 process.on('exit',()=>{capture.finalize();});
 return capture;
}
if(process.execArgv.some(x=>x.endsWith('github-historical-differential-v7157.cjs'))&&require.main!==module)install();
module.exports={MAX_SAMPLES,MAX_CAPTURE_BYTES,eligible,replay,createCapture,install};
