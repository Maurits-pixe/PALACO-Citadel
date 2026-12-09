'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {createExperiment,MAX_MESSAGE_BYTES}=require('./github-ed25519-primitive-experiment-v7156.cjs');
function fixture(){
 const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519'),message=Buffer.from('PALACO experimental primitive\0proof');
 const signature=crypto.sign(null,message,privateKey);return {publicKey,privateKey,message,signature};
}
const native=v=>crypto.verify(null,v.message,v.publicKey,v.signature);
test('v7.156 same exact valid tuple reduces native operations in synthetic experiment',()=>{
 const v=fixture(),s=createExperiment();for(let i=0;i<20;i++)assert.equal(s.verify(v),native(v));
 assert.equal(s.stats().native_calls,1);assert.equal(s.stats().hits,19);
 assert.equal(s.stats().authorization,'DENY');assert.equal(s.stats().release_approved,false);
});
test('v7.156 modified message never inherits a cached success',()=>{
 const v=fixture(),s=createExperiment();assert.equal(s.verify(v),true);v.message[0]^=1;
 assert.equal(s.verify(v),native(v));assert.equal(s.verify(v),false);assert.equal(s.stats().native_calls,3);
});
test('v7.156 altered signature never inherits a cached success',()=>{
 const v=fixture(),s=createExperiment();s.verify(v);v.signature[0]^=1;
 assert.equal(s.verify(v),native(v));assert.equal(s.verify(v),false);assert.equal(s.stats().hits,0);
});
test('v7.156 public key substitution never inherits a cached success',()=>{
 const v=fixture(),s=createExperiment();s.verify(v);v.publicKey=fixture().publicKey;
 assert.equal(s.verify(v),native(v));assert.equal(s.verify(v),false);assert.equal(s.stats().hits,0);
});
test('v7.156 same DER key in a new KeyObject gives exact tuple hit',()=>{
 const v=fixture(),s=createExperiment();s.verify(v);
 v.publicKey=crypto.createPublicKey(v.publicKey.export({type:'spki',format:'pem'}));
 assert.equal(s.verify(v),native(v));assert.equal(s.stats().hits,1);
});
test('v7.156 two valid distinct messages are independently verified',()=>{
 const v=fixture(),s=createExperiment();s.verify(v);v.message=Buffer.from('another domain');
 v.signature=crypto.sign(null,v.message,v.privateKey);assert.equal(s.verify(v),native(v));assert.equal(s.stats().native_calls,2);
});
test('v7.156 negative results are never cached',()=>{
 const v=fixture(),s=createExperiment();v.signature[0]^=1;
 assert.equal(s.verify(v),false);assert.equal(s.verify(v),false);assert.equal(s.stats().entries,0);assert.equal(s.stats().native_calls,2);
});
test('v7.156 entry budget saturation still performs native verification',()=>{
 const a=fixture(),b=fixture(),s=createExperiment({maxEntries:1});
 assert.equal(s.verify(a),native(a));assert.equal(s.verify(b),native(b));assert.equal(s.verify(b),native(b));
 assert.equal(s.stats().entries,1);assert.equal(s.stats().native_calls,3);
});
test('v7.156 byte budget saturation still performs native verification',()=>{
 const v=fixture(),s=createExperiment({maxKeyBytes:1});s.verify(v);s.verify(v);
 assert.equal(s.stats().entries,0);assert.equal(s.stats().native_calls,2);
});
test('v7.156 separate scopes do not share cached state',()=>{
 const v=fixture(),a=createExperiment(),b=createExperiment();a.verify(v);b.verify(v);
 assert.equal(b.stats().hits,0);assert.equal(b.stats().native_calls,1);
});
test('v7.156 closed scope clears entries and cannot be reused',()=>{
 const v=fixture(),s=createExperiment();s.verify(v);s.close();assert.equal(s.stats().entries,0);
 assert.equal(s.stats().estimated_tuple_bytes,0);assert.throws(()=>s.verify(v),/scope closed/);
});
test('v7.156 rejects shared input, oversized message and wrong signature size',()=>{
 const v=fixture(),s=createExperiment();
 assert.throws(()=>s.verify({...v,message:Buffer.from(new SharedArrayBuffer(1))}),/ordinary message/);
 assert.throws(()=>s.verify({...v,message:Buffer.alloc(MAX_MESSAGE_BYTES+1)}),/ordinary message/);
 assert.throws(()=>s.verify({...v,signature:Buffer.alloc(63)}),/Exact ordinary/);
 assert.equal(s.stats().native_calls,0);
});
test('v7.156 rejects private and non-Ed25519 keys',()=>{
 const v=fixture(),s=createExperiment(),other=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey;
 assert.throws(()=>s.verify({...v,publicKey:v.privateKey}),/Ed25519 public/);
 assert.throws(()=>s.verify({...v,publicKey:other}),/Ed25519 public/);
});
test('v7.156 bounded deterministic differential corpus with valid and invalid signatures',()=>{
 const v=fixture(),s=createExperiment();for(let i=0;i<32;i++){
  const message=Buffer.from('PALACO differential '+i),signature=crypto.sign(null,message,v.privateKey);
  const item={publicKey:v.publicKey,message,signature};
  assert.equal(s.verify(item),native(item));assert.equal(s.verify(item),native(item));
  const bad={...item,signature:Buffer.from(signature)};bad.signature[0]^=1;assert.equal(s.verify(bad),native(bad));
 }
 assert.equal(s.stats().calls,96);assert.equal(s.stats().native_calls,64);assert.equal(s.stats().hits,32);
});
