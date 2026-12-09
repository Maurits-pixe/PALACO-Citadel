'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {fingerprint,createObserver,MAX_BYTES}=require('./github-exact-dependency-v7163.cjs');
const hash=x=>fingerprint(x).sha256;
test('v7.163 structural equality includes trust, time, spent IDs and original bytes',()=>{
 const a={now:1,trust:{pin:'a'},spent:[],bytes:Buffer.from('x')};
 assert.equal(hash(a),hash({now:1,trust:{pin:'a'},spent:[],bytes:Buffer.from('x')}));
 for(const b of [{...a,now:2},{...a,trust:{pin:'b'}},{...a,spent:['x']},{...a,bytes:Buffer.from('y')}])assert.notEqual(hash(a),hash(b));
});
test('v7.163 preserves alias topology, order and missing versus undefined',()=>{
 const v={x:1};assert.notEqual(hash([v,v]),hash([{x:1},{x:1}]));
 assert.notEqual(hash({a:1,b:2}),hash({b:2,a:1}));assert.notEqual(hash({}),hash({x:undefined}));
});
test('v7.163 preserves surrogate code units, negative zero and sparse arrays',()=>{
 assert.notEqual(hash('\ud800'),hash('\ud801'));assert.notEqual(hash(-0),hash(0));assert.notEqual(hash(Array(1)),hash([undefined]));
});
test('v7.163 rejects accessor and proxy without executing user code',()=>{
 let called=0;const a={get x(){called++;return 1;}},b=new Proxy({},{ownKeys(){called++;return [];}});
 assert.throws(()=>hash(a),/Accessor/);assert.throws(()=>hash(b),/Unsupported/);assert.equal(called,0);
});
test('v7.163 rejects shared buffers and custom prototypes',()=>{
 assert.throws(()=>hash(Buffer.from(new SharedArrayBuffer(1))),/Shared/);
 assert.throws(()=>hash(new Date()),/prototype/);
});
test('v7.163 rejects oversized buffer before enumeration',()=>assert.throws(()=>hash(Buffer.alloc(MAX_BYTES+1)),/budget/));
test('v7.163 detects repeated structural input without skipping original calls',()=>{
 const o=createObserver();let n=0;const f=o.wrap(x=>{n++;return {x};});
 f({x:1});f({x:1});assert.equal(n,2);const r=o.report();assert.equal(r.repeated_structural_inputs,1);assert.equal(r.repeated_stable_successful_outcomes,1);assert.equal(r.cache_safety_proven,false);
});
test('v7.163 detects input mutation and does not count it as stable success',()=>{
 const o=createObserver(),f=o.wrap(x=>{x.n++;return 1;});f({n:0});f({n:0});assert.equal(o.report().changed,2);assert.equal(o.report().repeated_stable_successful_outcomes,0);
});
test('v7.163 detects divergent results for same structural input',()=>{
 const o=createObserver();let n=0;const f=o.wrap(()=>++n);f(1);f(1);assert.equal(o.report().divergent_output_groups,1);
});
test('v7.163 preserves error identity and sample cap',()=>{
 const o=createObserver({limit:1}),e=Error('DENY'),f=o.wrap(()=>{throw e;});
 assert.throws(f,x=>x===e);assert.throws(f,x=>x===e);assert.equal(o.report().failed,1);assert.equal(o.report().attempted,1);
});
test('v7.163 unsupported input and emission failure never skip original call',()=>{
 const o=createObserver({emit:()=>{throw Error('output');}}),v=new Date();
 assert.equal(o.wrap(x=>x)(v),v);assert.equal(o.report().unsupported,1);assert.equal(o.report().authorization,'DENY');
});
