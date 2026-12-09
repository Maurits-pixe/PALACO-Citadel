'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {createExperiment}=require('./github-ed25519-primitive-experiment-v7156.cjs');
const {createCapture,replay,MAX_SAMPLES}=require('./github-historical-differential-v7157.cjs');
function fixture(){
 const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519'),message=Buffer.from('PALACO historical differential fixture');
 const signature=crypto.sign(null,message,privateKey);
 return {args:[null,message,publicKey,signature],sample:{der:publicKey.export({format:'der',type:'spki'}),message,signature,expected:true}};
}
test('v7.157 captures original native outcomes and compares identical repeated tuples',()=>{
 const {args}=fixture(),reports=[],s=createCapture({maxSamples:3,emit:r=>reports.push(r)});
 for(let i=0;i<3;i++)assert.equal(s.verify(...args),true);
 assert.equal(reports.length,1);assert.equal(reports[0].samples,3);assert.equal(reports[0].experimental_hits,2);
 assert.equal(reports[0].experimental_native_calls,1);assert.equal(reports[0].authorization,'DENY');
 assert.equal(reports[0].full_history_verified,false);assert.equal(s.status().buffered_samples,0);
});
test('v7.157 captures negative signatures without reusing positive outcomes',()=>{
 const {args}=fixture(),s=createCapture({maxSamples:3});s.verify(...args);
 const bad=Buffer.from(args[3]);bad[0]^=1;
 assert.equal(s.verify(...args.slice(0,3),bad),false);assert.equal(s.verify(...args.slice(0,3),bad),false);
 const r=s.finalize();assert.equal(r.negative,2);assert.equal(r.experimental_hits,0);
});
test('v7.157 copies captured messages and signatures before later mutation',()=>{
 const {args}=fixture(),s=createCapture();s.verify(...args);args[1][0]^=1;args[3][0]^=1;
 assert.equal(s.finalize().positive,1);
});
test('v7.157 original native verification continues after capture completion',()=>{
 const {args}=fixture(),s=createCapture({maxSamples:1});s.verify(...args);args[3][0]^=1;
 assert.equal(s.verify(...args),false);assert.equal(s.finalize().samples,1);
});
test('v7.157 enforces bounded byte budget without skipping native call',()=>{
 const {args}=fixture(),s=createCapture({maxBytes:1});assert.equal(s.verify(...args),true);
 assert.equal(s.status().finished,true);assert.equal(s.finalize(),null);
});
test('v7.157 ignores unsupported native overloads and preserves outcome',()=>{
 const {args}=fixture(),s=createCapture();const pem=args[2].export({format:'pem',type:'spki'});
 assert.equal(s.verify(null,args[1],pem,args[3]),true);assert.equal(s.status().buffered_samples,0);
});
test('v7.157 detects changed original observed outcome',()=>{
 const {sample}=fixture();assert.throws(()=>replay([{...sample,expected:false}]),/Native replay contradicts/);
});
test('v7.157 detects experimental divergence and closes scope',()=>{
 const {sample}=fixture();let closed=false;
 const factory=()=>({verify:()=>false,close:()=>{closed=true;}});
 assert.throws(()=>replay([sample],{factory}),/Experimental replay differs/);assert.equal(closed,true);
});
test('v7.157 refuses unbounded or empty corpus',()=>{
 const {sample}=fixture();assert.throws(()=>replay([]),/Bounded nonempty/);
 assert.throws(()=>replay(Array(MAX_SAMPLES+1).fill(sample)),/Bounded nonempty/);
});
test('v7.157 report contains only aggregate metrics and never raw evidence',()=>{
 const {sample}=fixture(),r=replay([sample,sample]);
 assert.equal(r.samples,2);assert.equal(r.experimental_hits,1);assert.equal(r.production_speedup_verified,false);
 assert.ok(!JSON.stringify(r).includes(sample.message.toString()));
 assert.ok(!JSON.stringify(r).includes(sample.signature.toString('base64')));
 assert.equal(r.release_approved,false);
});
test('v7.157 repeated finalization emits once and no raw capture remains',()=>{
 const {args}=fixture(),reports=[],s=createCapture({emit:r=>reports.push(r)});s.verify(...args);
 assert.equal(s.finalize(),s.finalize());assert.equal(reports.length,1);assert.equal(s.status().buffered_bytes,0);
});
