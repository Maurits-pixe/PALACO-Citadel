'use strict';
// v7.162 diagnostic-only synchronous call graph. No proof caching or authority.
const assert=require('node:assert/strict');
const path=require('node:path');
const Module=require('node:module');
const TARGETS=Object.freeze({
 "github-attestation-witness-checkpoint-attestation-continuity.cjs": "verifyContinuity",
 "github-attestation-witness-checkpoint-attestation.cjs": "verifyCheckpointAttestation",
 "github-attestation-checkpoint-witness-continuity-checkpoint.cjs": "verifyWitnessContinuityCheckpoint",
 "github-attestation-checkpoint-witness-continuity.cjs": "verifyContinuity",
 "github-publication-attestation-continuity-checkpoint-witness.cjs": "verifyAttestationContinuityCheckpointWitness",
 "github-publication-witness-attestation-continuity-checkpoint.cjs": "verifyAttestationContinuityCheckpoint",
 "github-publication-witness-attestation-continuity.cjs": "verifyContinuity",
 "github-publication-witness-checkpoint-attestation.cjs": "verifyCheckpointAttestation",
 "github-publication-checkpoint-witness-continuity-checkpoint.cjs": "verifyWitnessContinuityCheckpoint",
 "github-publication-checkpoint-witness-continuity.cjs": "verifyContinuity",
 "github-receipt-witness-publication-continuity-checkpoint-witness.cjs": "verifyPublicationContinuityCheckpointWitness",
 "github-receipt-witness-publication-continuity-checkpoint.cjs": "verifyPublicationContinuityCheckpoint",
 "github-receipt-witness-publication-continuity.cjs": "verifyLedger",
 "github-receipt-witness-history-checkpoint-publication-receipts.cjs": "verifyPublicationReceipts"
});
const ROOT='FIXTURE_ROOT',MAX_NODES=32,MAX_DEPTH=128;
function createGraph({clock=()=>process.hrtime.bigint(),emit=()=>{},intervalNs=5_000_000_000n}={}){
 const nodes=new Map(),edges=new Map(),stack=[];
 let last=clock(),depthOverflow=false,emitting=false;
 function counters(){return {calls:0,completed:0,errors:0,inclusive:0n,residual:0n};}
 function compact(s){return {calls:s.calls,completed:s.completed,errors:s.errors,active:s.calls-s.completed-s.errors,
  inclusive_ns:Number(s.inclusive),residual_ns:Number(s.residual)};}
 function snapshot(){
  return {schema:'palaco.citadel.historical-dependency-profile/1',
   nodes:[...nodes].map(([name,s])=>({name,...compact(s)})),
   edges:[...edges.values()].map(({parent,child,s})=>({parent,child,...compact(s)})),
   active_stack:stack.map(f=>f.name),depth_overflow:depthOverflow,
   completed_invocations_only_timed:true,full_history_verified:false,
   production_speedup_verified:false,authorization:'DENY',release_approved:false};
 }
 function publish(force=false){
  const now=clock();
  if(emitting||!force&&now-last<intervalNs)return;
  last=now;emitting=true;
  try{emit(snapshot());}catch{/* Diagnostic emission does not change original outcomes. */}finally{emitting=false;}
 }
 function wrap(name,fn){
  assert.ok(typeof name==='string'&&name.length>0&&name.length<=256&&name!==ROOT,'Invalid profile node');
  assert.equal(typeof fn,'function');
  if(!nodes.has(name)){assert.ok(nodes.size<MAX_NODES,'Profile node budget exceeded');nodes.set(name,counters());}
  const n=nodes.get(name);
  return function(...args){
   // Diagnostic coverage becomes incomplete on excess depth, but original execution continues.
   if(stack.length>=MAX_DEPTH){depthOverflow=true;return Reflect.apply(fn,this,args);}
   const parent=stack.at(-1),parentName=parent?.name??ROOT;
   const key=JSON.stringify([parentName,name]);
   if(!edges.has(key))edges.set(key,{parent:parentName,child:name,s:counters()});
   const e=edges.get(key).s,f={name,start:clock(),childNs:0n};
   n.calls++;e.calls++;stack.push(f);publish();
   try{const result=Reflect.apply(fn,this,args);n.completed++;e.completed++;return result;}
   catch(error){n.errors++;e.errors++;throw error;}
   finally{
    const elapsed=clock()-f.start,residual=elapsed-f.childNs;
    stack.pop();
    for(const s of [n,e]){s.inclusive+=elapsed;s.residual+=residual;}
    if(parent)parent.childNs+=elapsed;
    publish();
   }
  };
 }
 return Object.freeze({wrap,snapshot,publish});
}
function install(){
 assert.equal(path.resolve(process.argv[1]),path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'Diagnostic test target only');
 const graph=createGraph({emit:report=>process.stderr.write('[historical-dependency-v7162] '+JSON.stringify(report)+'\n')});
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 assert.equal(typeof previous,'function');
 Module._extensions['.cjs']=function(module,filename){
  const result=previous(module,filename),base=path.basename(filename);
  if(path.dirname(filename)!==__dirname||!Object.hasOwn(TARGETS,base))return result;
  const name=TARGETS[base];assert.equal(typeof module.exports[name],'function','Missing diagnostic export '+base);
  module.exports[name]=graph.wrap(base+'#'+name,module.exports[name]);
  return result;
 };
 process.on('exit',()=>graph.publish(true));
 return graph;
}
if(process.execArgv.some(x=>x.endsWith('github-historical-dependency-v7162.cjs'))&&require.main!==module)install();
module.exports={TARGETS,ROOT,MAX_NODES,MAX_DEPTH,createGraph,install};
