'use strict';
// Bounded diagnostics only. Never substitutes a replay result for an original decision.
const assert=require('node:assert/strict');
const {captureContext}=require('./github-immutable-context-v7165.cjs');
const {fingerprint}=require('./github-exact-dependency-v7163.cjs');
const {canonical}=require('./github-custodian-key-registry.cjs');
const MAX_CONTEXTS=4,MAX_ATTEMPTS=16;
const changedHex=s=>(s[0]==='a'?'b':'a')+s.slice(1);
const PROBES=Object.freeze([
 Object.freeze({name:'publication_pin',expected:/Two signed receipts and independent exact publication digest pin required/,mutate:a=>({...a,independentPublicationPin:changedHex(a.publicationDigest)})}),
 Object.freeze({name:'invalid_time',expected:/Two signed receipts and independent exact publication digest pin required/,mutate:a=>({...a,now:-1})}),
 Object.freeze({name:'revoked_custodian',expected:/Receipt custodian independence or active trust boundary violation/,mutate:a=>({...a,trusts:[{...a.trusts[0],status:'REVOKED'},a.trusts[1]]})}),
 Object.freeze({name:'spent_receipt',expected:/Publication receipt replay, conflicting exact proof or unauthorized GO/,mutate:a=>{
  const id=JSON.parse(a.receipts[0].toString('utf8')).payload.receipt_id;
  assert.match(id,/^[a-f0-9]{64}$/);return {...a,spentReceiptIds:[...(a.spentReceiptIds||[]),id]};
 }}),
 Object.freeze({name:'signature_bit',expected:/Invalid publication receipt Ed25519 signature/,mutate:a=>{
  const env=JSON.parse(a.receipts[0].toString('utf8')),sig=Buffer.from(env.signature,'base64url');
  assert.equal(sig.length,64);sig[0]^=1;env.signature=sig.toString('base64url');
  return {...a,receipts:[canonical(env),a.receipts[1]]};
 }})
]);
function reviewOnly(out){
 assert.ok(out&&out.decision==='HOLD'&&out.publication==='DENY'&&out.release_approved===false&&out.root_activated===false,'Original result is not review-only');
}
function assess(snapshot,original,invoke){
 reviewOnly(original);
 const digest=fingerprint(original).sha256,id=snapshot.metadata.input_sha256;
 const outcomes=[];
 for(const probe of PROBES){
  let observed='PROBE_ERROR';
  try{
   const fresh=snapshot.materialize();
   assert.equal(fresh.length,1,'Expected single receipt verification context');
   const altered=[probe.mutate(fresh[0])];
   assert.notEqual(fingerprint(altered).sha256,id,'Probe did not change context');
   try{invoke(altered);observed='UNEXPECTED_ACCEPTANCE';}
   catch(e){observed=e instanceof Error&&probe.expected.test(e.message)?'EXPECTED_REJECTION':'UNEXPECTED_ERROR';}
  }catch{/* malformed probe is incomplete, not evidence of rejection */}
  outcomes.push({name:probe.name,outcome:observed});
 }
 let restored=false;
 try{
  const fresh=snapshot.materialize();
  const result=invoke(fresh);reviewOnly(result);
  restored=fingerprint(fresh).sha256===id&&fingerprint(result).sha256===digest;
 }catch{/* no restoration claim */}
 return {outcomes,restored,all_expected:restored&&outcomes.every(x=>x.outcome==='EXPECTED_REJECTION')};
}
function createObserver({emit=()=>{},limit=MAX_CONTEXTS,maxAttempts=MAX_ATTEMPTS}={}){
 assert.ok(Number.isSafeInteger(limit)&&limit>=1&&limit<=MAX_CONTEXTS,'Context budget');
 assert.ok(Number.isSafeInteger(maxAttempts)&&maxAttempts>=limit&&maxAttempts<=MAX_ATTEMPTS,'Attempt budget');
 const seen=new Set(),results=[];
 let attempts=0,unsupported=0,originalFailures=0,repeated=0;
 function report(){
  return {schema:'palaco.citadel.mutation-replay-assurance/1',attempts,unsupported,original_failures:originalFailures,repeated,
   contexts:results.length,restored_contexts:results.filter(x=>x.restored).length,
   expected_rejections:results.flatMap(x=>x.outcomes).filter(x=>x.outcome==='EXPECTED_REJECTION').length,
   unexpected_acceptances:results.flatMap(x=>x.outcomes).filter(x=>x.outcome==='UNEXPECTED_ACCEPTANCE').length,
   complete_contexts:results.filter(x=>x.all_expected).length,failed_contexts:results.filter(x=>!x.all_expected).length,
   results:results.map(x=>({restored:x.restored,all_expected:x.all_expected,outcomes:x.outcomes.map(y=>({...y}))})),
   independent_process_verified:false,full_history_verified:false,cache_safety_proven:false,
   authorization:'DENY',release_approved:false};
 }
 function publish(){try{emit(report());}catch{}}
 function wrap(fn){
  assert.equal(typeof fn,'function');
  return function(...args){
   if(results.length>=limit||attempts>=maxAttempts)return Reflect.apply(fn,this,args);
   attempts++;let snapshot;
   try{snapshot=captureContext(args);}catch{unsupported++;publish();return Reflect.apply(fn,this,args);}
   const id=snapshot.metadata.input_sha256;
   if(seen.has(id)){repeated++;snapshot.close();publish();return Reflect.apply(fn,this,args);}
   let original;
   try{original=Reflect.apply(fn,this,args);}catch(e){originalFailures++;snapshot.close();publish();throw e;}
   seen.add(id);
   try{
    assert.equal(fingerprint(args).sha256,id,'Original input mutation');
    results.push(assess(snapshot,original,a=>Reflect.apply(fn,this,a)));
   }catch{results.push({restored:false,all_expected:false,outcomes:[]});}
   finally{snapshot.close();publish();}
   return original;
  };
 }
 return {wrap,report};
}
module.exports={PROBES,MAX_CONTEXTS,MAX_ATTEMPTS,assess,createObserver};
