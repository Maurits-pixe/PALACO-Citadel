'use strict';
// Diagnostic only: structural input equality is not authorization or cache safety.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {types}=require('node:util');
const Module=require('node:module');
const path=require('node:path');
const TARGET='github-receipt-witness-history-checkpoint-publication-receipts.cjs';
const MAX_BYTES=8*1024*1024,MAX_NODES=50000,MAX_DEPTH=96,MAX_SAMPLES=64;
function fingerprint(value){
 const h=crypto.createHash('sha256').update('PALACO DIAGNOSTIC INPUT GRAPH v7.163\0');
 const seen=new Map();let bytes=0,nodes=0;
 function add(b){bytes+=b.length;assert.ok(bytes<=MAX_BYTES,'Input byte budget');h.update(b);}
 function token(s){const b=Buffer.from(s,'utf8'),len=Buffer.alloc(4);len.writeUInt32BE(b.length);add(len);add(b);}
 function visit(v,depth){
  assert.ok(depth<=MAX_DEPTH&&++nodes<=MAX_NODES,'Input graph budget');
  if(v===null){token('null');return;}
  if(v===undefined){token('undefined');return;}
  if(typeof v==='boolean'){token(v?'true':'false');return;}
  if(typeof v==='string'){
   // UTF-16 code units preserve lone surrogates, unlike UTF-8 conversion.
   assert.ok(v.length<=MAX_BYTES/2,'Input string budget');token('string');const b=Buffer.from(v,'utf16le');token(String(b.length));add(b);return;
  }
  if(typeof v==='number'){assert.ok(Number.isFinite(v),'Unsupported number');token('number');const b=Buffer.alloc(8);b.writeDoubleBE(v);add(b);return;}
  assert.ok(typeof v==='object'&&!types.isProxy(v),'Unsupported input object');
  if(seen.has(v)){token('ref');token(String(seen.get(v)));return;}
  seen.set(v,seen.size);token('object');token(String(seen.get(v)));
  const proto=Object.getPrototypeOf(v);
  if(Buffer.isBuffer(v)){
   assert.equal(proto,Buffer.prototype,'Unsupported buffer prototype');
   assert.equal(Object.getPrototypeOf(v.buffer),ArrayBuffer.prototype,'Shared input buffer');
   assert.ok(v.length<=MAX_BYTES-bytes,'Input buffer budget');
   // Visible bytes only; no claim of backing-store identity or overlap.
   const keys=Reflect.ownKeys(v);assert.equal(keys.length,v.length,'Extra buffer properties');
   assert.ok(keys.every((k,i)=>k===String(i)),'Unexpected buffer properties');
   token('buffer');token(String(v.length));add(v);return;
  }
  assert.ok(proto===Object.prototype||proto===null||proto===Array.prototype,'Unsupported object prototype');
  token(proto===Array.prototype?'array':proto===null?'null-prototype':'plain');
  token(Object.isExtensible(v)?'extensible':'sealed');
  const keys=Reflect.ownKeys(v);assert.ok(keys.length<=MAX_NODES-nodes,'Input property budget');token(String(keys.length));
  for(const k of keys){
   assert.equal(typeof k,'string','Symbol input property');
   const d=Object.getOwnPropertyDescriptor(v,k);assert.ok(d&&Object.hasOwn(d,'value'),'Accessor input property');
   visit(k,depth+1);token((d.enumerable?'e':'-')+(d.configurable?'c':'-')+(d.writable?'w':'-'));visit(d.value,depth+1);
  }
 }
 visit(value,0);return {sha256:h.digest('hex'),bytes,nodes};
}
function createObserver({emit=()=>{},limit=MAX_SAMPLES}={}){
 assert.ok(Number.isSafeInteger(limit)&&limit>0&&limit<=MAX_SAMPLES,'Invalid sample budget');
 const groups=new Map();let attempted=0,eligible=0,unsupported=0,changed=0,success=0,failed=0,outputUnsupported=0;
 function report(){
  const rows=[...groups.values()];
  return {schema:'palaco.citadel.exact-dependency-input-observation/1',attempted,eligible,unsupported,changed,success,failed,
   output_unsupported:outputUnsupported,distinct_input_digests:rows.length,repeated_structural_inputs:eligible-rows.length,
   repeated_stable_successful_outcomes:rows.reduce((n,r)=>n+[...r.outputs.values()].reduce((a,c)=>a+Math.max(0,c-1),0),0),
   divergent_output_groups:rows.filter(r=>r.outputs.size>1).length,
   sampled_only:true,backing_store_identity_verified:false,cache_safety_proven:false,full_history_verified:false,
   authorization:'DENY',release_approved:false};
 }
 function safe(v){try{return fingerprint(v);}catch{return null;}}
 function publish(){try{emit(report());}catch{}}
 function wrap(fn){
  assert.equal(typeof fn,'function');
  return function(...args){
   if(attempted>=limit)return Reflect.apply(fn,this,args);
   attempted++;const before=safe(args);
   if(!before){unsupported++;publish();return Reflect.apply(fn,this,args);}
   eligible++;let g=groups.get(before.sha256);
   if(!g){g={stable_successes:0,outputs:new Map()};groups.set(before.sha256,g);}
   let out,ok=false;
   try{out=Reflect.apply(fn,this,args);ok=true;success++;return out;}
   catch(e){failed++;throw e;}
   finally{
    const after=safe(args);
    if(!after||after.sha256!==before.sha256)changed++;
    else if(ok){const result=safe(out);if(result){g.outputs.set(result.sha256,(g.outputs.get(result.sha256)??0)+1);g.stable_successes++;}else outputUnsupported++;}
    publish();
   }
  };
 }
 return {wrap,report};
}
function install(){
 assert.equal(path.resolve(process.argv[1]),path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'Test target only');
 const observer=createObserver({emit:r=>process.stderr.write('[exact-dependency-v7163] '+JSON.stringify(r)+'\n')});
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 Module._extensions['.cjs']=function(module,filename){
  const result=previous(module,filename);
  if(filename===path.join(__dirname,TARGET))module.exports.verifyPublicationReceipts=observer.wrap(module.exports.verifyPublicationReceipts);
  return result;
 };
 return observer;
}
if(process.execArgv.some(x=>x.endsWith('github-exact-dependency-v7163.cjs'))&&require.main!==module)install();
module.exports={fingerprint,createObserver,MAX_BYTES,MAX_NODES,MAX_DEPTH,MAX_SAMPLES};
