'use strict';
// Candidate diagnostic data only; never independent execution or release evidence.
const assert=require('node:assert/strict');
const INTERVAL=4096,MAX_CALLS=1000000,MAX_BYTES=512*1024*1024,MAX_ANCHORS=245;
const marker='[fixture-prefix-v7161] ';
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function anchorDue(n){return n===1024||n>0&&n<=MAX_CALLS&&n%INTERVAL===0;}
function validate(rows){
 assert.ok(Array.isArray(rows)&&rows.length<=MAX_ANCHORS,'Bounded prefix anchors required');
 let calls=0,bytes=0,time=0;
 for(const r of rows){
  assert.ok(r&&Object.getPrototypeOf(r)===Object.prototype,'Plain prefix record required');
  assert.deepEqual(Object.keys(r).sort(),['calls','bytes','unsupported','overflow','sha256','elapsed_ns','authorization','release_approved'].sort(),'Unexpected prefix fields');
  assert.equal(r.calls,calls===0?1024:calls===1024?4096:calls+INTERVAL,'Missing, duplicate or reordered prefix anchor');
  assert.ok(anchorDue(r.calls)&&Number.isSafeInteger(r.bytes)&&r.bytes>bytes&&r.bytes<=MAX_BYTES,'Invalid prefix byte count');
  assert.ok(Number.isSafeInteger(r.elapsed_ns)&&r.elapsed_ns>time,'Invalid prefix monotonic timing');
  assert.ok(r.unsupported===0&&r.overflow===false&&isSha(r.sha256),'Incomplete prefix coverage');
  assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
  calls=r.calls;bytes=r.bytes;time=r.elapsed_ns;
 }
 return rows;
}
function extract(stderr){
 assert.equal(typeof stderr,'string');
 const rows=[];
 for(const line of stderr.split(/\r?\n/)){
  if(!line.startsWith(marker))continue;
  assert.ok(rows.length<MAX_ANCHORS,'Too many prefix anchors');
  rows.push(JSON.parse(line.slice(marker.length)));
 }
 return validate(rows);
}
function comparePrefixes(native,experimental){
 validate(native);validate(experimental);
 const count=Math.min(native.length,experimental.length);
 let last=null,mismatch=null;
 for(let i=0;i<count;i++){
  const a=native[i],b=experimental[i];
  if(a.calls!==b.calls||a.bytes!==b.bytes||a.sha256!==b.sha256){mismatch=a.calls;break;}
  last={calls:a.calls,bytes:a.bytes,sha256:a.sha256,native_elapsed_ns:a.elapsed_ns,experimental_elapsed_ns:b.elapsed_ns,
   prefix_elapsed_ratio:a.elapsed_ns/b.elapsed_ns};
 }
 return Object.freeze({schema:'palaco.citadel.progressive-transcript-comparison/1',
  native_last_calls:native.at(-1)?.calls??0,experimental_last_calls:experimental.at(-1)?.calls??0,
  matching_prefix_calls:last?.calls??0,matching_prefix_bytes:last?.bytes??0,
  last_matching_anchor:last,first_mismatching_anchor:mismatch,
  all_common_anchors_match:count>0&&mismatch===null,
  partial_prefix_only:true,full_history_verified:false,production_speedup_verified:false,
  independent_execution_verified:false,optimization_approved:false,authorization:'DENY',release_approved:false});
}
module.exports={INTERVAL,MAX_ANCHORS,anchorDue,validate,extract,comparePrefixes};
