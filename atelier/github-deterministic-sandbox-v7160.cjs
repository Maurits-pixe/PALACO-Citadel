'use strict';
const assert=require('node:assert/strict');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {classify,TIMEOUT_MS,MAX_OUTPUT}=require('./github-historical-sandbox-v7159.cjs');
const {TARGET}=require('./github-deterministic-fixture-v7160.cjs');
const PRELOAD=path.join(__dirname,'github-deterministic-transcript-v7160.cjs');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function valid(t){
 return t&&Number.isSafeInteger(t.calls)&&t.calls>0&&Number.isSafeInteger(t.bytes)&&t.bytes>0&&
 t.unsupported===0&&t.overflow===false&&isSha(t.sha256)&&t.authorization==='DENY'&&t.release_approved===false;
}
function compare(a,b){
 const sameTests=a.complete&&b.complete&&JSON.stringify(a.names)===JSON.stringify(b.names);
 const sameTranscript=Boolean(sameTests&&valid(a.transcript)&&valid(b.transcript)&&
 a.transcript.calls===b.transcript.calls&&a.transcript.bytes===b.transcript.bytes&&a.transcript.sha256===b.transcript.sha256);
 return {schema:'palaco.citadel.deterministic-fixture-comparison/1',native_complete:a.complete,experimental_complete:b.complete,
 native_reason:a.reason??null,experimental_reason:b.reason??null,native_elapsed_ns:a.elapsed_ns,experimental_elapsed_ns:b.elapsed_ns,
 matching_complete_test_outcomes:Boolean(sameTests),matching_complete_eligible_primitive_transcript:sameTranscript,
 eligible_calls:sameTranscript?a.transcript.calls:null,elapsed_ratio:sameTranscript&&b.elapsed_ns>0?a.elapsed_ns/b.elapsed_ns:null,
 all_fixture_bytes_verified:false,full_history_verified:false,production_speedup_verified:false,optimization_approved:false,
 authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function extract(stderr){
 const records=stderr.split(/\r?\n/).filter(l=>l.startsWith('[fixture-final-v7160] '));
 if(records.length!==1)return null;
 try{return JSON.parse(records[0].slice('[fixture-final-v7160] '.length));}catch{return null;}
}
function run(mode){
 assert.ok(mode==='native'||mode==='experimental');
 const env={...process.env,PALACO_FIXTURE_MODE:mode};delete env.NODE_OPTIONS;delete env.NODE_PATH;
 const start=process.hrtime.bigint(),r=spawnSync(process.execPath,['--require',PRELOAD,TARGET],
 {env,encoding:'utf8',timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
 const elapsed_ns=Number(process.hrtime.bigint()-start);
 for(const l of (r.stderr||'').split('\n'))if(l.startsWith('[fixture-prefix-v7160] '))console.log(mode+' '+l);
 return {...classify(r,elapsed_ns),transcript:extract(r.stderr||'')};
}
if(require.main===module){
 const report=compare(run('native'),run('experimental'));console.log(JSON.stringify(report,null,2));
 if(!report.matching_complete_eligible_primitive_transcript)process.exitCode=1;
}
module.exports={compare,extract,run};
