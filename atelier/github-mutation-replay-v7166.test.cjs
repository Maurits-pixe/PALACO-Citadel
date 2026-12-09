'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {canonical}=require('./github-custodian-key-registry.cjs');
const {captureContext}=require('./github-immutable-context-v7165.cjs');
const {fingerprint}=require('./github-exact-dependency-v7163.cjs');
const {PROBES,assess,createObserver}=require('./github-mutation-replay-v7166.cjs');
const id='c'.repeat(64),sig=Buffer.alloc(64,7).toString('base64url');
const fixture=()=>({publicationDigest:'a'.repeat(64),independentPublicationPin:'a'.repeat(64),now:42,
 trusts:[{status:'ACTIVE'},{status:'ACTIVE'}],spentReceiptIds:[],
 receipts:[canonical({payload:{receipt_id:id},signature:sig}),Buffer.from('other')]});
const result=()=>Object.freeze({decision:'HOLD',publication:'DENY',release_approved:false,root_activated:false});
function verify(a){
 if(a.independentPublicationPin!==a.publicationDigest||a.now<0)throw Error('Two signed receipts and independent exact publication digest pin required');
 if(a.trusts[0].status!=='ACTIVE')throw Error('Receipt custodian independence or active trust boundary violation');
 if(a.spentReceiptIds.includes(id))throw Error('Publication receipt replay, conflicting exact proof or unauthorized GO');
 if(JSON.parse(a.receipts[0].toString()).signature!==sig)throw Error('Invalid publication receipt Ed25519 signature');
 return result();
}
test('v7.166 all five probes must be expected rejections and clean replay must match',()=>{
 const a=fixture(),s=captureContext([a]),r=assess(s,verify(a),x=>verify(...x));
 assert.equal(r.outcomes.length,5);assert.ok(r.outcomes.every(x=>x.outcome==='EXPECTED_REJECTION'));assert.equal(r.restored,true);assert.equal(r.all_expected,true);
});
test('v7.166 probes do not alter original graph or later clean materializations',()=>{
 const a=fixture(),h=fingerprint([a]).sha256,s=captureContext([a]);assess(s,verify(a),x=>verify(...x));
 assert.equal(fingerprint([a]).sha256,h);assert.equal(fingerprint(s.materialize()).sha256,h);
});
test('v7.166 signature probe changes one bit while preserving signed payload',()=>{
 const a=fixture(),b=PROBES.find(p=>p.name==='signature_bit').mutate(a);
 const x=JSON.parse(a.receipts[0]),y=JSON.parse(b.receipts[0]);
 assert.deepEqual(x.payload,y.payload);const v=Buffer.from(x.signature,'base64url'),w=Buffer.from(y.signature,'base64url');
 assert.equal(v[0]^w[0],1);assert.deepEqual(v.subarray(1),w.subarray(1));
});
test('v7.166 unexpected acceptance is not classified as rejection',()=>{
 const a=fixture(),s=captureContext([a]),r=assess(s,result(),()=>result());
 assert.equal(r.all_expected,false);assert.ok(r.outcomes.every(x=>x.outcome==='UNEXPECTED_ACCEPTANCE'));
});
test('v7.166 unrelated error cannot satisfy expected rejection contract',()=>{
 const a=fixture(),r=assess(captureContext([a]),result(),()=>{throw Error('unrelated');});
 assert.equal(r.all_expected,false);assert.ok(r.outcomes.every(x=>x.outcome==='UNEXPECTED_ERROR'));assert.equal(r.restored,false);
});
test('v7.166 malformed probe is incomplete and not accepted as rejection',()=>{
 const a=fixture();a.receipts[0]=Buffer.from('bad');
 const r=assess(captureContext([a]),result(),()=>{throw Error('unrelated');});
 assert.equal(r.all_expected,false);assert.ok(r.outcomes.some(x=>x.outcome==='PROBE_ERROR'));
});
test('v7.166 clean replay output mismatch invalidates otherwise expected mutations',()=>{
 const a=fixture(),r=assess(captureContext([a]),result(),x=>({...verify(...x),extra:1}));
 assert.ok(r.outcomes.every(x=>x.outcome==='EXPECTED_REJECTION'));assert.equal(r.restored,false);
});
test('v7.166 review-only policy required before probing',()=>{
 const a=fixture();assert.throws(()=>assess(captureContext([a]),{...result(),release_approved:true},()=>result()),/review-only/);
});
test('v7.166 observer executes originals and preserves original result identity',()=>{
 let calls=0;const original=result(),o=createObserver(),f=o.wrap(a=>{calls++;verify(a);return original;});
 assert.equal(f(fixture()),original);assert.equal(f(fixture()),original);assert.equal(calls,8);
 assert.equal(o.report().complete_contexts,1);assert.equal(o.report().repeated,1);
});
test('v7.166 observer preserves original error identity without probes',()=>{
 const o=createObserver(),e=Error('original');let n=0;const f=o.wrap(()=>{n++;throw e;});
 assert.throws(()=>f(fixture()),x=>x===e);assert.equal(n,1);assert.equal(o.report().original_failures,1);
});
test('v7.166 unsupported input passes through and bounded contexts never authorize',()=>{
 const o=createObserver({limit:1,maxAttempts:2}),f=o.wrap(a=>a instanceof Date?result():verify(a));
 f(new Date());f(fixture());f(fixture());const r=o.report();assert.equal(r.unsupported,1);assert.equal(r.attempts,2);
 assert.equal(r.contexts,1);assert.equal(r.authorization,'DENY');assert.equal(r.cache_safety_proven,false);
});
test('v7.166 original input mutation excludes complete context',()=>{
 const o=createObserver(),f=o.wrap(a=>{a.now++;return result();});f(fixture());
 assert.equal(o.report().failed_contexts,1);assert.equal(o.report().complete_contexts,0);
});
