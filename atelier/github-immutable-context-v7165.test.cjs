'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {captureContext,copyGraph,createReplayObserver}=require('./github-immutable-context-v7165.cjs');
const {fingerprint}=require('./github-exact-dependency-v7163.cjs');
test('v7.165 private snapshot detaches evidence, trust, time and replay IDs',()=>{
 const a={bytes:Buffer.from('x'),trust:{pin:'original'},now:42,spent:[]},s=captureContext([a]);
 a.bytes[0]=121;a.trust.pin='changed';a.now=43;a.spent.push('spent');
 const [v]=s.materialize();assert.equal(v.bytes.toString(),'x');assert.equal(v.trust.pin,'original');assert.equal(v.now,42);assert.deepEqual(v.spent,[]);
});
test('v7.165 separate materializations do not share mutable bytes or objects',()=>{
 const s=captureContext([{bytes:Buffer.from('x'),nested:{n:1}}]),a=s.materialize(),b=s.materialize();
 a[0].bytes[0]=121;a[0].nested.n=2;assert.equal(b[0].bytes.toString(),'x');assert.equal(b[0].nested.n,1);
});
test('v7.165 preserves aliases, cycles, sparse arrays, property order and descriptors',()=>{
 const b=Buffer.from('x'),x=Object.create(null);x.a=b;x.b=b;x.self=x;x.sparse=Array(2);Object.defineProperty(x,'hidden',{value:1});Object.preventExtensions(x);
 const a=[x],c=captureContext(a).materialize();assert.equal(c[0].a,c[0].b);assert.equal(c[0].self,c[0]);
 assert.equal(0 in c[0].sparse,false);assert.equal(fingerprint(c).sha256,fingerprint(a).sha256);assert.equal(Object.isExtensible(c[0]),false);
});
test('v7.165 rejects distinct overlapping Buffer views but preserves same-object aliases',()=>{
 const b=Buffer.alloc(10);assert.throws(()=>copyGraph([b.subarray(0,6),b.subarray(5,9)]),/Overlapping/);
 const c=copyGraph([b,b]);assert.equal(c[0],c[1]);
});
test('v7.165 disjoint Buffer views detach without changing visible bytes',()=>{
 const b=Buffer.from('abcd'),c=copyGraph([b.subarray(0,2),b.subarray(2)]);b.fill(0);assert.equal(c[0].toString(),'ab');assert.equal(c[1].toString(),'cd');
});
test('v7.165 rejects shared, custom, accessor and proxy input without executing getter',()=>{
 let touched=0;assert.throws(()=>copyGraph(Buffer.from(new SharedArrayBuffer(1))),/Shared/);
 assert.throws(()=>copyGraph({get a(){touched++;return 1;}}),/Accessor/);
 assert.throws(()=>copyGraph(new Proxy({},{ownKeys(){touched++;return [];}})),/Unsupported/);assert.equal(touched,0);
 assert.throws(()=>copyGraph(new Date()),/prototype/);
});
test('v7.165 closed context cannot materialize and never authorizes reuse',()=>{
 const s=captureContext([1]);s.close();assert.throws(()=>s.materialize(),/closed/);assert.equal(s.metadata.authorization,'DENY');assert.equal(s.metadata.release_approved,false);
});
test('v7.165 distinct context is replayed once while repeated originals still execute',()=>{
 let n=0;const o=createReplayObserver(),f=o.wrap(x=>{n++;return {x};});
 assert.deepEqual(f(1),{x:1});f(1);f(2);assert.equal(n,5);const r=o.report();
 assert.equal(r.distinct_replayed_contexts,2);assert.equal(r.matching_replays,2);assert.equal(r.repeated_contexts,1);assert.equal(r.proof_result_cache,false);
});
test('v7.165 divergent replay does not replace original result',()=>{
 let n=0;const o=createReplayObserver(),f=o.wrap(()=>++n);assert.equal(f(),1);assert.equal(o.report().divergences,1);
});
test('v7.165 original error identity preserved and failed input not replayed',()=>{
 const o=createReplayObserver(),e=Error('DENY'),f=o.wrap(()=>{throw e;});assert.throws(()=>f(1),x=>x===e);assert.equal(o.report().original_failures,1);assert.equal(o.report().distinct_replayed_contexts,0);
});
test('v7.165 original input mutation excludes replay equivalence',()=>{
 const o=createReplayObserver(),f=o.wrap(x=>{x.n++;return x.n;});assert.equal(f({n:1}),2);assert.equal(o.report().divergences,1);
});
test('v7.165 replay budget and unsupported inputs preserve original invocations',()=>{
 const o=createReplayObserver({limit:1,maxAttempts:2});let n=0;const f=o.wrap(()=>++n);f(new Date());f(1);f(2);
 assert.equal(n,4);assert.equal(o.report().attempts,2);assert.equal(o.report().unsupported,1);assert.equal(o.report().distinct_replayed_contexts,1);
});
