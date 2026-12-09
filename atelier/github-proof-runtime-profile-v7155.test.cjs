'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createProfiler,TARGETS}=require('./github-proof-runtime-profile-v7155.cjs');
function fixture(){
 let tick=0n;const reports=[];
 const p=createProfiler({clock:()=>++tick,emit:r=>reports.push(r),intervalNs:0n});
 return {p,reports};
}
test('v7.155 profiler preserves original receiver and exact returned identity',()=>{
 const {p}=fixture(),receiver={id:1},out={decision:'HOLD'};
 const f=p.wrap('x',function(a){assert.equal(this,receiver);assert.equal(a,42);return out;});
 assert.equal(f.call(receiver,42),out);assert.equal(p.snapshot()[0].completed,1);
});
test('v7.155 profiler preserves thrown error identity',()=>{
 const {p}=fixture(),error=Error('DENY'),f=p.wrap('x',()=>{throw error;});
 assert.throws(f,e=>e===error);assert.equal(p.snapshot()[0].errors,1);
});
test('v7.155 repeats full original call without caching',()=>{
 const {p}=fixture();let calls=0;const f=p.wrap('x',()=>++calls);
 assert.equal(f(),1);assert.equal(f(),2);assert.equal(p.snapshot()[0].calls,2);
});
test('v7.155 reports active nested calls and inclusive timing',()=>{
 const {p,reports}=fixture(),inner=p.wrap('inner',()=>1),outer=p.wrap('outer',()=>inner());
 assert.equal(outer(),1);assert.ok(reports.some(r=>r.some(x=>x.name==='outer'&&x.active===1)));
 assert.ok(p.snapshot().every(s=>s.completed===1&&s.inclusive_ms>0&&s.active===0));
});
test('v7.155 diagnostic emission failure cannot replace original result or error',()=>{
 const p=createProfiler({emit:()=>{throw Error('output');},intervalNs:0n}),e=Error('original');
 assert.equal(p.wrap('x',()=>42)(),42);assert.throws(p.wrap('y',()=>{throw e;}),x=>x===e);
});
test('v7.155 targets only named historical verification modules',()=>{
 assert.equal(Object.keys(TARGETS).length,5);assert.ok(Object.isFrozen(TARGETS));
});
