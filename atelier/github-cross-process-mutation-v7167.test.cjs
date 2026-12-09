'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {encode,decode,sha}=require('./github-context-transport-v7167.cjs');
const {fingerprint}=require('./github-exact-dependency-v7163.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const {validateResponse,replay,createObserver}=require('./github-cross-process-mutation-v7167.cjs');
function response(f,out){return {schema:'palaco.citadel.cross-process-mutation/1',frame_sha256:f.sha256,input_sha256:f.input_sha256,output_sha256:out,
 outcomes:PROBES.map(p=>({name:p.name,outcome:'EXPECTED_REJECTION'})),restored:true,all_expected:true,authorization:'DENY',release_approved:false};}
const child=r=>({status:0,stdout:JSON.stringify(r),stderr:''});
test('v7.167 exact transport preserves descriptors, aliases, cycles, sparse arrays and bytes',()=>{
 const b=Buffer.from('abc'),x=Object.create(null);x.b=b;x.alias=b;x.self=x;x.sparse=Array(2);x.n=-0;x.s='\ud800';Object.defineProperty(x,'hidden',{value:undefined});Object.preventExtensions(x);
 const a=[x],f=encode(a),d=decode(f.bytes,f.sha256).args;assert.equal(fingerprint(a).sha256,fingerprint(d).sha256);assert.equal(d[0].b,d[0].alias);assert.equal(d[0].self,d[0]);assert.equal(0 in d[0].sparse,false);assert.notEqual(d[0].b,b);
});
test('v7.167 original mutation cannot change encoded snapshot',()=>{const a=[Buffer.from('x')],f=encode(a);a[0][0]=121;assert.equal(decode(f.bytes,f.sha256).args[0].toString(),'x');});
test('v7.167 refuses altered bytes and wrong external frame digest',()=>{const f=encode([1]);assert.throws(()=>decode(Buffer.concat([f.bytes,Buffer.from(' ')]),f.sha256),/digest mismatch/);});
test('v7.167 rejects rehashed noncanonical transport',()=>{const f=encode([1]),b=Buffer.concat([f.bytes,Buffer.from(' ')]);assert.throws(()=>decode(b,sha(b)),/Noncanonical/);});
test('v7.167 rejects forward references',()=>{const f=encode([1]),t=JSON.parse(f.bytes);t[2]=['ref',0];const b=Buffer.from(JSON.stringify(t));assert.throws(()=>decode(b,sha(b)),/backward reference/);});
test('v7.167 rejects shared and overlapping buffers',()=>{assert.throws(()=>encode([Buffer.from(new SharedArrayBuffer(1))]),/Shared/);const b=Buffer.alloc(8);assert.throws(()=>encode([b.subarray(0,5),b.subarray(4)]),/Overlapping/);});
test('v7.167 exact response requires all five rejections and clean replay',()=>{const f=encode([1]),o='a'.repeat(64),r=response(f,o);assert.deepEqual(validateResponse(child(r),f,o),r);r.outcomes.pop();assert.throws(()=>validateResponse(child(r),f,o));});
test('v7.167 rejects wrong frame, input or output binding',()=>{const f=encode([1]),o='a'.repeat(64);for(const k of ['frame_sha256','input_sha256','output_sha256'])assert.throws(()=>validateResponse(child({...response(f,o),[k]:'b'.repeat(64)}),f,o));});
test('v7.167 rejects timeout, nonzero exit, noise and malformed response',()=>{const f=encode([1]),o='a'.repeat(64),c=child(response(f,o));assert.throws(()=>validateResponse({...c,error:{code:'ETIMEDOUT'}},f,o));assert.throws(()=>validateResponse({...c,status:1},f,o));assert.throws(()=>validateResponse({...c,stderr:'noise'},f,o));assert.throws(()=>validateResponse({...c,stdout:'{}'},f,o));});
test('v7.167 real child rejects invalid original context',()=>{const f=encode([{}]);assert.throws(()=>replay(f,'a'.repeat(64)),/Worker incomplete or failed/);});
test('v7.167 observer executes every original and preserves identity',()=>{let calls=0;const original={decision:'HOLD',publication:'DENY',release_approved:false},o=createObserver({worker:response}),f=o.wrap(()=>{calls++;return original;});assert.equal(f(1),original);assert.equal(f(1),original);assert.equal(calls,2);assert.equal(o.report().matched_contexts,1);assert.equal(o.report().repeated,1);});
test('v7.167 worker failure cannot replace original result or authorize',()=>{const original={decision:'HOLD',publication:'DENY',release_approved:false},o=createObserver({worker:()=>{throw Error('timeout');}});assert.equal(o.wrap(()=>original)(1),original);assert.equal(o.report().failed_contexts,1);assert.equal(o.report().authorization,'DENY');});
test('v7.167 original error propagates without worker',()=>{const e=Error('original'),o=createObserver({worker:()=>assert.fail('worker must not run')});assert.throws(()=>o.wrap(()=>{throw e;})(1),x=>x===e);assert.equal(o.report().original_failures,1);});
