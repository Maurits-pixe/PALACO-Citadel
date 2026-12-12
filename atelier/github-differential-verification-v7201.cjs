'use strict';
// Separate exact Git checkout, real original and current verifiers, identical signed input.
// Counts are observations, not a bypass or a persistent verification cache.
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),path=require('node:path'),fs=require('node:fs');
const {execFileSync}=require('node:child_process'),{performance}=require('node:perf_hooks'),{serialize,deserialize}=require('node:v8');
const BASELINE='2d922880c3068f43aee78ae170a7b07beaa6643c';
const {registry95}=require('./github-differential-fixture-v7201.cjs');
const current=require('./github-root-registry-v7195.cjs'),currentS=require('./github-reviewer-succession-v7193.cjs');
function baseline(){
 const root=process.env.PALACO_DIFFERENTIAL_BASELINE;assert.ok(root&&path.isAbsolute(root),'Absolute baseline checkout required');
 const dir=fs.realpathSync(root);
 assert.notEqual(dir,fs.realpathSync(path.join(__dirname,'..')),'Baseline must be separate');
 const git=(...args)=>execFileSync('git',['-C',dir,...args],{encoding:'utf8',timeout:15000}).trim();
 assert.equal(git('rev-parse','HEAD'),BASELINE,'Baseline commit mismatch');
 assert.equal(git('status','--porcelain','--untracked-files=all'),'','Baseline checkout modified');
 return {registry:require(path.join(dir,'atelier/github-root-registry-v7195.cjs')),snapshot:require(path.join(dir,'atelier/github-reviewer-succession-v7193.cjs'))};
}
function measured(registry,snapshot,input,stage){
 const oldVerify=crypto.verify,oldSnapshot=snapshot.verifiedSnapshot;
 let signatures=0,replays=0;const start=performance.now();
 crypto.verify=function(...args){signatures++;return Reflect.apply(oldVerify,this,args);};
 snapshot.verifiedSnapshot=function(...args){replays++;return Reflect.apply(oldSnapshot,this,args);};
 try{
  try{const records=registry.recordsFor(input,stage);return {accepted:true,records,digests:records.map(registry.stageDigest),replays,signatures,ms:performance.now()-start};}
  catch(e){return {accepted:false,error:e.message,code:e.code??null,replays,signatures,ms:performance.now()-start};}
 }finally{crypto.verify=oldVerify;snapshot.verifiedSnapshot=oldSnapshot;}
}
function compare(t,old,input,stage,expected){
 // V8 cloning preserves Buffer evidence; structuredClone would convert it to Uint8Array.
 const bytes=serialize(input);
 const before=measured(old.registry,old.snapshot,deserialize(bytes),stage);
 const after=measured(current,currentS,deserialize(bytes),stage);
 t.diagnostic(JSON.stringify({case:expected.label,stage,old:{accepted:before.accepted,replays:before.replays,signatures:before.signatures,ms:Math.round(before.ms)},current:{accepted:after.accepted,replays:after.replays,signatures:after.signatures,ms:Math.round(after.ms)}}));
 assert.equal(before.accepted,expected.accepted,'Unexpected original decision');
 assert.equal(after.accepted,before.accepted,'Decision changed');
 if(expected.accepted){
  assert.deepEqual(after.records,before.records,'Evidence structure changed');
  assert.equal(JSON.stringify(after.records),JSON.stringify(before.records),'Evidence bytes changed');
  assert.deepEqual(after.digests,before.digests,'Evidence digest changed');
  assert.equal(before.replays,expected.replays);assert.equal(after.replays,1);
  assert.ok(after.signatures<=before.signatures,'Signature verification count increased');
  if(stage===3)assert.ok(after.signatures<before.signatures,'No reduction in redundant crypto calls');
 }else{
  assert.match(before.error,expected.error);assert.match(after.error,expected.error);
  assert.equal(after.code,before.code,'Rejection code changed');
 }
}
test('v7.201 original and consolidated three-stage evidence: exact decisions, bytes, digests and operation counts',t=>{
 const old=baseline();
 registry95(x=>{
  for(const [stage,replays] of [[1,1],[2,2],[3,4]])compare(t,old,x.trust,stage,{label:'valid-stage-'+stage,accepted:true,replays});
  const e=x.trust.emergency;
  compare(t,old,{...x.trust,emergency:{...e,external_enrollment_sha256:'0'.repeat(64)}},1,{label:'bad-enrollment-anchor',accepted:false,error:/enrollment anchor mismatch/});
  compare(t,old,{...x.trust,emergency:{...e,receipt:{...e.receipt,signatures:{...e.receipt.signatures,'emergency-root':[]}}}},2,{label:'missing-emergency-root-pair',accepted:false,error:/Two signatures/});
  compare(t,old,{...x.trust,external_review:{...x.trust.external_review,evidence_sha256:'0'.repeat(64)}},3,{label:'bad-review-anchor',accepted:false,error:/review anchor mismatch/});
  compare(t,old,{...x.trust,receipt:{...x.trust.receipt,signatures:{...x.trust.receipt.signatures,assessor:[]}}},3,{label:'missing-assessor-pair',accepted:false,error:/Two signatures/});
  compare(t,old,x.trust,3,{label:'valid-after-rejections',accepted:true,replays:4});
 });
});
