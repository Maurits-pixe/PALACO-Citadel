'use strict';
// Private detached diagnostic snapshots, never an authorization or trust source.
const assert=require('node:assert/strict');
const {types}=require('node:util');
const {fingerprint,MAX_BYTES,MAX_NODES,MAX_DEPTH}=require('./github-exact-dependency-v7163.cjs');
function copyGraph(value){
 const seen=new Map(),ranges=new Map();let nodes=0,bytes=0;
 function copy(v,depth){
  assert.ok(++nodes<=MAX_NODES&&depth<=MAX_DEPTH,'Snapshot graph budget');
  if(v===null||v===undefined||typeof v==='boolean')return v;
  if(typeof v==='number'){assert.ok(Number.isFinite(v),'Unsupported number');return v;}
  if(typeof v==='string'){bytes+=v.length*2;assert.ok(bytes<=MAX_BYTES,'Snapshot byte budget');return v;}
  assert.ok(typeof v==='object'&&!types.isProxy(v),'Unsupported snapshot object');
  if(seen.has(v))return seen.get(v);
  const proto=Object.getPrototypeOf(v);
  if(Buffer.isBuffer(v)){
   assert.equal(proto,Buffer.prototype,'Unsupported buffer prototype');
   assert.equal(Object.getPrototypeOf(v.buffer),ArrayBuffer.prototype,'Shared input buffer');
   assert.ok(Object.isExtensible(v),'Nonextensible buffer unsupported');
   bytes+=v.length;assert.ok(bytes<=MAX_BYTES,'Snapshot byte budget');
   const keys=Reflect.ownKeys(v);assert.ok(keys.length===v.length&&keys.every((k,i)=>k===String(i)),'Unexpected buffer properties');
   const start=v.byteOffset,end=start+v.length,old=ranges.get(v.buffer)||[];
   assert.ok(old.every(r=>end<=r.start||start>=r.end),'Overlapping distinct buffer views');
   old.push({start,end});ranges.set(v.buffer,old);
   const out=Buffer.alloc(v.length);v.copy(out);seen.set(v,out);return out;
  }
  assert.ok(proto===Object.prototype||proto===null||proto===Array.prototype,'Unsupported object prototype');
  const out=proto===Array.prototype?[]:Object.create(proto);seen.set(v,out);
  const keys=Reflect.ownKeys(v);assert.ok(keys.length<=MAX_NODES-nodes,'Snapshot property budget');
  for(const key of keys){
   assert.equal(typeof key,'string','Symbol property unsupported');
   bytes+=key.length*2;assert.ok(bytes<=MAX_BYTES,'Snapshot byte budget');
   const d=Object.getOwnPropertyDescriptor(v,key);
   assert.ok(d&&Object.hasOwn(d,'value'),'Accessor input property');
   Object.defineProperty(out,key,{...d,value:copy(d.value,depth+1)});
  }
  if(!Object.isExtensible(v))Object.preventExtensions(out);
  return out;
 }
 return copy(value,0);
}
function captureContext(args){
 assert.ok(Array.isArray(args),'Argument array required');
 const before=fingerprint(args);
 const privateGraph=copyGraph(args);
 assert.equal(fingerprint(privateGraph).sha256,before.sha256,'Detached snapshot differs');
 assert.equal(fingerprint(args).sha256,before.sha256,'Input changed during capture');
 const metadata=Object.freeze({schema:'palaco.citadel.detached-verification-context/1',input_sha256:before.sha256,
  framed_bytes:before.bytes,nodes:before.nodes,backing_store_identity_verified:false,authorization:'DENY',release_approved:false});
 let closed=false;
 return Object.freeze({metadata,materialize(){
  assert.ok(!closed,'Snapshot closed');
  const fresh=copyGraph(privateGraph);
  assert.equal(fingerprint(fresh).sha256,before.sha256,'Snapshot materialization differs');
  return fresh;
 },close(){closed=true;}});
}
function createReplayObserver({emit=()=>{},limit=4,maxAttempts=16}={}){
 assert.ok(Number.isSafeInteger(limit)&&limit>0&&limit<=4,'Replay budget');
 assert.ok(Number.isSafeInteger(maxAttempts)&&maxAttempts>=limit&&maxAttempts<=16,'Attempt budget');
 const seen=new Set();let attempts=0,unsupported=0,originalFailures=0,replays=0,matches=0,divergences=0,repeated=0;
 function report(){return {schema:'palaco.citadel.detached-context-replay/1',attempts,unsupported,original_failures:originalFailures,
  distinct_replayed_contexts:replays,matching_replays:matches,divergences,repeated_contexts:repeated,
  original_verification_always_executed:true,proof_result_cache:false,cache_safety_proven:false,
  full_history_verified:false,authorization:'DENY',release_approved:false};}
 function publish(){try{emit(report());}catch{}}
 function wrap(fn){
  assert.equal(typeof fn,'function');
  return function(...args){
   if(attempts>=maxAttempts||replays>=limit)return Reflect.apply(fn,this,args);
   attempts++;let snapshot;
   try{snapshot=captureContext(args);}catch{unsupported++;publish();return Reflect.apply(fn,this,args);}
   const id=snapshot.metadata.input_sha256;
   if(seen.has(id)){repeated++;snapshot.close();publish();return Reflect.apply(fn,this,args);}
   let original;
   try{original=Reflect.apply(fn,this,args);}catch(e){originalFailures++;snapshot.close();publish();throw e;}
   seen.add(id);replays++;
   try{
    const originalDigest=fingerprint(original).sha256;
    assert.equal(fingerprint(args).sha256,id,'Original input mutation');
    const fresh=snapshot.materialize(),replayed=Reflect.apply(fn,this,fresh);
    assert.equal(fingerprint(fresh).sha256,id,'Replay input mutation');
    assert.equal(fingerprint(replayed).sha256,originalDigest,'Replay output differs');
    matches++;
   }catch{divergences++;}finally{snapshot.close();publish();}
   return original;
  };
 }
 return {wrap,report};
}
module.exports={copyGraph,captureContext,createReplayObserver};
