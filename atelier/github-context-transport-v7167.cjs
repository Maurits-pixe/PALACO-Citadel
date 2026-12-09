'use strict';
// Exact bounded diagnostic transport. No external trust or production authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {captureContext}=require('./github-immutable-context-v7165.cjs');
const {fingerprint,MAX_NODES,MAX_DEPTH}=require('./github-exact-dependency-v7163.cjs');
const MAX_FRAME=24*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function encode(args){
 const snapshot=captureContext(args);
 try{
  const fresh=snapshot.materialize(),seen=new Map();let nodes=0;
  function pack(v,depth){
   assert.ok(++nodes<=MAX_NODES&&depth<=MAX_DEPTH,'Transport graph budget');
   if(v===null)return ['null'];
   if(v===undefined)return ['undefined'];
   if(typeof v==='number')return ['number',Object.is(v,-0)?'-0':String(v)];
   if(typeof v==='string'||typeof v==='boolean')return [typeof v,v];
   if(seen.has(v))return ['ref',seen.get(v)];
   const id=seen.size;seen.set(v,id);
   if(Buffer.isBuffer(v))return ['buffer',id,v.toString('base64')];
   const proto=Object.getPrototypeOf(v),kind=proto===Array.prototype?'array':proto===null?'null-prototype':'plain';
   return ['object',id,kind,Object.isExtensible(v),Reflect.ownKeys(v).map(k=>{
    const d=Object.getOwnPropertyDescriptor(v,k);
    return [k,d.enumerable,d.configurable,d.writable,pack(d.value,depth+1)];
   })];
  }
  const bytes=Buffer.from(JSON.stringify(['PALACO-CITADEL-DIAGNOSTIC-CONTEXT/1',snapshot.metadata.input_sha256,pack(fresh,0)]));
  assert.ok(bytes.length<=MAX_FRAME,'Transport frame budget');
  return {bytes,sha256:sha(bytes),input_sha256:snapshot.metadata.input_sha256};
 }finally{snapshot.close();}
}
function decode(bytes,expected){
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=MAX_FRAME,'Transport frame budget');
 assert.match(expected,/^[a-f0-9]{64}$/);assert.equal(sha(bytes),expected,'Transport frame digest mismatch');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),frame=JSON.parse(text);
 assert.ok(Array.isArray(frame)&&frame.length===3&&frame[0]==='PALACO-CITADEL-DIAGNOSTIC-CONTEXT/1','Invalid transport frame');
 assert.match(frame[1],/^[a-f0-9]{64}$/);
 const seen=[];let nodes=0;
 function unpack(t,depth){
  assert.ok(++nodes<=MAX_NODES&&depth<=MAX_DEPTH&&Array.isArray(t),'Transport graph budget or tag');
  const [kind,v]=t;
  if(kind==='null'||kind==='undefined'){assert.equal(t.length,1);return kind==='null'?null:undefined;}
  if(kind==='string'||kind==='boolean'){assert.equal(t.length,2);assert.equal(typeof v,kind);return v;}
  if(kind==='number'){assert.equal(t.length,2);assert.equal(typeof v,'string');const n=Number(v);
   assert.ok(Number.isFinite(n)&&(v==='-0'||String(n)===v),'Noncanonical number');return n;}
  if(kind==='ref'){assert.equal(t.length,2);assert.ok(Number.isSafeInteger(v)&&v>=0&&v<seen.length,'Invalid backward reference');return seen[v];}
  assert.equal(v,seen.length,'Nonsequential object ID');
  if(kind==='buffer'){
   assert.equal(t.length,3);assert.equal(typeof t[2],'string');const raw=Buffer.from(t[2],'base64');
   assert.equal(raw.toString('base64'),t[2],'Noncanonical Buffer encoding');const b=Buffer.alloc(raw.length);raw.copy(b);seen.push(b);return b;
  }
  assert.equal(kind,'object');assert.equal(t.length,5);
  const [,id,proto,ext,props]=t;
  assert.ok(['array','null-prototype','plain'].includes(proto)&&typeof ext==='boolean'&&Array.isArray(props),'Invalid object record');
  assert.ok(props.length<=MAX_NODES-nodes,'Property budget');
  const obj=proto==='array'?[]:Object.create(proto==='null-prototype'?null:Object.prototype);seen.push(obj);
  const keys=new Set();
  for(const p of props){
   assert.ok(Array.isArray(p)&&p.length===5&&typeof p[0]==='string'&&p.slice(1,4).every(x=>typeof x==='boolean'),'Invalid descriptor');
   const [key,enumerable,configurable,writable,child]=p;
   assert.ok(!keys.has(key),'Duplicate property');keys.add(key);
   Object.defineProperty(obj,key,{enumerable,configurable,writable,value:unpack(child,depth+1)});
  }
  if(!ext)Object.preventExtensions(obj);return obj;
 }
 const args=unpack(frame[2],0);
 assert.ok(Array.isArray(args),'Argument array required');
 assert.equal(fingerprint(args).sha256,frame[1],'Decoded context fingerprint mismatch');
 const canonical=encode(args);
 assert.ok(canonical.bytes.equals(bytes),'Noncanonical transport frame');
 return {args,input_sha256:frame[1],frame_sha256:expected};
}
module.exports={MAX_FRAME,sha,encode,decode};
