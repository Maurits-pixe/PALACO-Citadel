'use strict';
// Separate terminal capacity report from scheduled valid prefix anchors.
const assert=require('node:assert/strict');
const {anchorDue,validate,comparePrefixes}=require('./github-progressive-prefix-v7161.cjs');
const MAX_CALLS=1000000,MAX_BYTES=512*1024*1024,MAX_COST=256+256*1024+64+13;
const PREFIX='[fixture-prefix-v7161] ',TERMINAL='[fixture-saturation-v7164] ';
function createEmitter({transcript,clock=()=>process.hrtime.bigint(),emit}){
 const start=clock();let stopped=false;
 function add(der,message,signature,result){
  if(stopped)return;
  const outcome=transcript.add(der,message,signature,result);
  const fields=()=>({...transcript.report(),elapsed_ns:Number(clock()-start),authorization:'DENY',release_approved:false});
  if(outcome.reason){
   stopped=true;emit(TERMINAL+JSON.stringify({...fields(),reason:outcome.reason,rejected_cost:outcome.cost}));return;
  }
  if(anchorDue(outcome.calls))emit(PREFIX+JSON.stringify(fields()));
 }
 return {add};
}
function extract(stderr){
 const prefixes=[];let terminal=null;
 for(const line of stderr.split(/\r?\n/)){
  if(line.startsWith(PREFIX)){
   assert.equal(terminal,null,'Scheduled prefix after saturation');
   assert.ok(prefixes.length<245,'Too many prefix records');
   prefixes.push(JSON.parse(line.slice(PREFIX.length)));
  }else if(line.startsWith(TERMINAL)){
   assert.equal(terminal,null,'Repeated saturation report');
   terminal=JSON.parse(line.slice(TERMINAL.length));
   assert.ok(terminal&&Object.getPrototypeOf(terminal)===Object.prototype,'Invalid saturation report');
  }
 }
 validate(prefixes);
 if(terminal){
  assert.deepEqual(Object.keys(terminal).sort(),['calls','bytes','unsupported','overflow','sha256','elapsed_ns','authorization','release_approved','reason','rejected_cost'].sort(),'Unexpected saturation fields');
  const last=prefixes.at(-1),calls=last?.calls??0,bytes=last?.bytes??0,time=last?.elapsed_ns??0;
  const next=calls===0?1024:calls===1024?4096:calls+4096;
  assert.ok(Number.isSafeInteger(terminal.calls)&&terminal.calls>=calls&&terminal.calls<next&&terminal.calls<=MAX_CALLS,'Missing scheduled prefix before saturation');
  assert.ok(Number.isSafeInteger(terminal.bytes)&&terminal.bytes>=bytes&&terminal.bytes<=MAX_BYTES,'Invalid saturation byte count');
  assert.ok(Number.isSafeInteger(terminal.elapsed_ns)&&terminal.elapsed_ns>time,'Invalid saturation timing');
  assert.ok(terminal.unsupported===0&&terminal.overflow===true&&/^[a-f0-9]{64}$/.test(terminal.sha256),'Invalid saturation boundary');
  assert.equal(terminal.authorization,'DENY');assert.equal(terminal.release_approved,false);
  assert.ok(Number.isSafeInteger(terminal.rejected_cost)&&terminal.rejected_cost>=13&&terminal.rejected_cost<=MAX_COST,'Invalid rejected tuple cost');
  if(terminal.reason==='CALL_CAP')assert.equal(terminal.calls,MAX_CALLS,'Unsubstantiated call cap');
  else {assert.equal(terminal.reason,'BYTE_CAP');assert.ok(terminal.calls<MAX_CALLS&&terminal.bytes+terminal.rejected_cost>MAX_BYTES,'Unsubstantiated byte cap');}
  if(last&&terminal.calls===last.calls){assert.equal(terminal.bytes,last.bytes);assert.equal(terminal.sha256,last.sha256);}
 }
 return {prefixes,terminal};
}
function compareArms(a,b){
 const partial=comparePrefixes(a.prefixes,b.prefixes);
 return {...partial,native_saturated:Boolean(a.terminal),experimental_saturated:Boolean(b.terminal),
  native_saturation_calls:a.terminal?.calls??null,experimental_saturation_calls:b.terminal?.calls??null,
  complete_transcript_possible:!a.terminal&&!b.terminal,
  full_history_verified:false,optimization_approved:false,authorization:'DENY',release_approved:false};
}
module.exports={MAX_CALLS,MAX_BYTES,MAX_COST,PREFIX,TERMINAL,createEmitter,extract,compareArms};
