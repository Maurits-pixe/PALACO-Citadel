'use strict';
// Offline validation of a captured CI log excerpt. Pins must be obtained independently.
// Does not authenticate GitHub, prove completeness of the original log, or authorize release.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const MAX_BYTES=64*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hex=(x,n)=>typeof x==='string'&&x.length===n&&/^[a-f0-9]+$/.test(x);
const exact=(o,keys)=>{assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain evidence required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected evidence fields');};
const META=['repository','workflow_path','workflow_id','run_id','run_attempt','job_id','head_sha','checkout_sha','checkout_tree_sha','baseline_sha'];
const CASES=Object.freeze([
 ['valid-stage-1',1,true,1,1],['valid-stage-2',2,true,2,1],['valid-stage-3',3,true,4,1],
 ['bad-enrollment-anchor',1,false,1,1],['missing-emergency-root-pair',2,false,2,1],
 ['bad-review-anchor',3,false,4,1],['missing-assessor-pair',3,false,4,1],['valid-after-rejections',3,true,4,1]
]);
function verifyExcerpt(bytes,pins){
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=MAX_BYTES,'Excerpt byte budget');
 exact(pins,[...META,'excerpt_sha256']);
 assert.ok(hex(pins.excerpt_sha256,64)&&sha(bytes)===pins.excerpt_sha256,'Independent excerpt digest mismatch');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),e=JSON.parse(text);
 assert.equal(JSON.stringify(e)+'\n',text,'Non-exact evidence encoding');
 exact(e,['schema',...META,'status','conclusion','job_conclusion','lines']);
 assert.equal(e.schema,'palaco.citadel.differential-log-excerpt/1');
 for(const k of META)assert.equal(e[k],pins[k],'Run metadata mismatch: '+k);
 for(const k of ['head_sha','checkout_sha','checkout_tree_sha','baseline_sha'])assert.ok(hex(e[k],40),'Invalid Git identifier');
 for(const k of ['workflow_id','run_id','run_attempt','job_id'])assert.ok(Number.isSafeInteger(e[k])&&e[k]>0,'Invalid run identifier');
 assert.ok(typeof e.repository==='string'&&/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(e.repository),'Invalid repository');
 assert.equal(e.workflow_path,'.github/workflows/atelier-v7201-differential.yml');
 assert.equal(e.status,'completed','Run incomplete');assert.equal(e.conclusion,'success','Run not successful');assert.equal(e.job_conclusion,'success','Job not successful');
 assert.ok(Array.isArray(e.lines)&&e.lines.length===13,'Excerpt line count mismatch');
 const messages=e.lines.map(line=>{assert.ok(typeof line==='string'&&line.length<=4096,'Invalid log line');const m=line.match(/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z) (.*)$/);assert.ok(m,'Invalid timestamped log line');return m[2];});
 assert.ok(messages[0].startsWith('HEAD is now at '+e.checkout_sha.slice(0,7)+' Merge '+e.head_sha+' into '),'Checkout log mismatch');
 assert.ok(messages[1].startsWith('HEAD is now at '+e.baseline_sha.slice(0,7)+' '),'Baseline log mismatch');
 const cases=[];
 for(let i=0;i<CASES.length;i++){
  const [label,stage,accepted,oldReplay,newReplay]=CASES[i],line=messages[i+2];
  assert.ok(line.startsWith('# {'),'Missing comparison diagnostic');
  const raw=line.slice(2),r=JSON.parse(raw);assert.equal(JSON.stringify(r),raw,'Non-exact diagnostic encoding');
  exact(r,['case','stage','old','current']);assert.equal(r.case,label,'Case sequence mismatch');assert.equal(r.stage,stage,'Stage mismatch');
  for(const [side,replays] of [['old',oldReplay],['current',newReplay]]){
   const v=r[side];exact(v,['accepted','replays','signatures','ms']);assert.equal(v.accepted,accepted,'Decision mismatch');assert.equal(v.replays,replays,'Replay count mismatch');
   for(const k of ['signatures','ms'])assert.ok(Number.isSafeInteger(v[k])&&v[k]>0&&v[k]<=100000000,'Invalid metric');
  }
  assert.ok(r.current.signatures<=r.old.signatures,'Signature count increased');
  if(stage===3)assert.ok(r.current.signatures<r.old.signatures,'Redundant verification not reduced');
  cases.push(r);
 }
 assert.deepEqual(messages.slice(10),['# tests 1','# pass 1','# fail 0'],'Test totals mismatch');
 const a=cases[2],b=cases[7];
 for(const r of [a,b]){assert.equal(r.old.signatures,a.old.signatures,'Repeated original count mismatch');assert.equal(r.current.signatures,a.current.signatures,'Repeated current count mismatch');}
 return Object.freeze({schema:'palaco.citadel.verified-differential-log-excerpt/1',run_id:e.run_id,job_id:e.job_id,head_sha:e.head_sha,checkout_sha:e.checkout_sha,baseline_sha:e.baseline_sha,excerpt_sha256:pins.excerpt_sha256,
 cases_verified:8,positive_cases:4,negative_cases:4,full_stage_old_signatures:a.old.signatures,full_stage_current_signatures:a.current.signatures,
 full_stage_old_ms:a.old.ms,full_stage_current_ms:a.current.ms,full_stage_speedup:a.old.ms/a.current.ms,signature_reduction:1-a.current.signatures/a.old.signatures,
 fixture_integrity_verified:true,original_log_completeness_verified:false,github_origin_cryptographically_verified:false,independent_attestation_verified:false,performance_generalization_verified:false,authorization:'DENY',release_approved:false});
}
module.exports={MAX_BYTES,verifyExcerpt};
