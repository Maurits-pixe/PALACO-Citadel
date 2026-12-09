'use strict';
// v7.159 — separate child processes, unchanged original test file. No production authority.
const assert=require('node:assert/strict');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const TARGET=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const PRELOAD=path.join(__dirname,'github-historical-sandbox-preload-v7159.cjs');
const TIMEOUT_MS=120000,MAX_OUTPUT=8*1024*1024;
function parseTap(output){
 const lines=output.split(/\r?\n/),rows=[],plans=[],summary={};
 for(const l of lines){
  const m=l.match(/^(ok|not ok) (\d+) - (.+)$/);
  if(m)rows.push({status:m[1],number:Number(m[2]),name:m[3]});
  const p=l.match(/^1\.\.(\d+)$/);if(p)plans.push(Number(p[1]));
  const s=l.match(/^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/);
  if(s){assert.ok(!Object.hasOwn(summary,s[1]),'Repeated TAP summary');summary[s[1]]=Number(s[2]);}
 }
 assert.ok(plans.length===1&&plans[0]>0&&rows.length===plans[0],'Incomplete top-level TAP plan');
 assert.ok(rows.every((r,i)=>r.number===i+1&&r.status==='ok'&&!/ # (?:SKIP|TODO)\b/i.test(r.name)),'Failed, skipped or discontinuous TAP result');
 assert.equal(summary.tests,rows.length,'TAP test count mismatch');
 assert.equal(summary.pass,rows.length,'TAP pass count mismatch');
 for(const k of ['fail','cancelled','skipped','todo'])assert.equal(summary[k],0,'Incomplete TAP success: '+k);
 return rows.map(r=>r.name);
}
function classify(result,elapsed_ns){
 const base={elapsed_ns,status:result.status??null,signal:result.signal??null};
 if(result.error||result.status!==0)return {...base,complete:false,reason:result.error?.code||'NONZERO_OR_SIGNAL'};
 try{return {...base,complete:true,names:parseTap(result.stdout||'')};}
 catch(e){return {...base,complete:false,reason:e.message};}
}
function compare(native,experimental){
 const complete=native.complete&&experimental.complete;
 const same=complete&&JSON.stringify(native.names)===JSON.stringify(experimental.names);
 return {schema:'palaco.citadel.bounded-historical-sandbox/1',
  native_complete:native.complete,experimental_complete:experimental.complete,
  native_reason:native.reason??null,experimental_reason:experimental.reason??null,
  native_elapsed_ns:native.elapsed_ns,experimental_elapsed_ns:experimental.elapsed_ns,
  native_tests:native.names?.length??0,experimental_tests:experimental.names?.length??0,
  matching_complete_test_outcomes:same,elapsed_ratio:same&&experimental.elapsed_ns>0?native.elapsed_ns/experimental.elapsed_ns:null,
  same_fixture_bytes_verified:false,full_history_verified:false,production_speedup_verified:false,
  optimization_approved:false,authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function run(mode){
 assert.ok(mode==='native'||mode==='experimental','Unknown sandbox mode');
 const args=mode==='experimental'?['--require',PRELOAD,TARGET]:[TARGET];
 const env={...process.env};delete env.NODE_OPTIONS;delete env.NODE_PATH;
 const start=process.hrtime.bigint();
 const r=spawnSync(process.execPath,args,{env,encoding:'utf8',timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
 const elapsed_ns=Number(process.hrtime.bigint()-start);
 // Only aggregate counts and bounded diagnostics are emitted, never raw evidence.
 if(mode==='experimental'){
  const lines=(r.stderr||'').split('\n').filter(l=>l.startsWith('[sandbox-primitive] '));
  if(lines.length===1)console.log(lines[0]);
 }
 return classify(r,elapsed_ns);
}
if(require.main===module){
 const native=run('native'),experimental=run('experimental'),report=compare(native,experimental);
 console.log(JSON.stringify(report,null,2));
 if(!report.matching_complete_test_outcomes)process.exitCode=1;
}
module.exports={TIMEOUT_MS,MAX_OUTPUT,parseTap,classify,compare,run};
