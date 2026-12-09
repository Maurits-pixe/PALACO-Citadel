'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createGraph,TARGETS,ROOT,MAX_NODES,MAX_DEPTH}=require('./github-historical-dependency-v7162.cjs');
function fixture(){let t=0n;const reports=[];const g=createGraph({clock:()=>t,emit:r=>reports.push(r),intervalNs:0n});return {g,reports,advance:n=>{t+=BigInt(n);}};}
test('v7.162 preserves receiver, input and exact output identity',()=>{
 const {g}=fixture(),receiver={},out={decision:'HOLD'};
 const f=g.wrap('a',function(x){assert.equal(this,receiver);assert.equal(x,42);return out;});assert.equal(f.call(receiver,42),out);
 assert.equal(g.snapshot().nodes[0].completed,1);
});
test('v7.162 separates parent inclusive and child residual time',()=>{
 const {g,advance}=fixture(),child=g.wrap('child',()=>advance(7)),parent=g.wrap('parent',()=>{advance(3);child();advance(2);});
 parent();const r=g.snapshot(),p=r.nodes.find(x=>x.name==='parent'),c=r.nodes.find(x=>x.name==='child');
 assert.equal(p.inclusive_ns,12);assert.equal(p.residual_ns,5);assert.equal(c.inclusive_ns,7);
 assert.equal(r.edges.find(x=>x.parent==='parent'&&x.child==='child').calls,1);
 assert.equal(r.edges.find(x=>x.parent===ROOT).calls,1);
});
test('v7.162 repeated dependency calls remain fully executed',()=>{
 const {g}=fixture();let calls=0;const child=g.wrap('child',()=>++calls),parent=g.wrap('parent',()=>[child(),child()]);
 assert.deepEqual(parent(),[1,2]);assert.equal(g.snapshot().edges.find(x=>x.child==='child').calls,2);
});
test('v7.162 propagates original errors and attributes both failed frames',()=>{
 const {g}=fixture(),error=Error('DENY'),child=g.wrap('child',()=>{throw error;}),parent=g.wrap('parent',child);
 assert.throws(parent,e=>e===error);assert.ok(g.snapshot().nodes.every(n=>n.errors===1&&n.active===0));
});
test('v7.162 records active call path before completion',()=>{
 const {g,reports}=fixture(),child=g.wrap('child',()=>1),parent=g.wrap('parent',child);parent();
 assert.ok(reports.some(r=>r.active_stack.join('/')==='parent/child'));assert.deepEqual(g.snapshot().active_stack,[]);
});
test('v7.162 distinct parents preserve separate edges',()=>{
 const {g}=fixture(),child=g.wrap('child',()=>1);g.wrap('a',child)();g.wrap('b',child)();
 assert.deepEqual(g.snapshot().edges.filter(e=>e.child==='child').map(e=>e.parent),['a','b']);
});
test('v7.162 emission errors do not override verifier results or errors',()=>{
 const g=createGraph({intervalNs:0n,emit:()=>{throw Error('output');}}),e=Error('original');
 assert.equal(g.wrap('a',()=>3)(),3);assert.throws(g.wrap('b',()=>{throw e;}),x=>x===e);
});
test('v7.162 bounded depth preserves original recursive computation',()=>{
 const {g}=fixture();let f;f=g.wrap('recursive',n=>n?1+f(n-1):0);
 assert.equal(f(MAX_DEPTH+4),MAX_DEPTH+4);assert.equal(g.snapshot().depth_overflow,true);
});
test('v7.162 bounds registered nodes',()=>{
 const {g}=fixture();for(let i=0;i<MAX_NODES;i++)g.wrap('n'+i,()=>0);
 assert.throws(()=>g.wrap('overflow',()=>0),/node budget/);
});
test('v7.162 allowlist is fixed and output cannot authorize release',()=>{
 const {g}=fixture(),r=g.snapshot();assert.equal(Object.keys(TARGETS).length,14);assert.ok(Object.isFrozen(TARGETS));
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.full_history_verified,false);
});
