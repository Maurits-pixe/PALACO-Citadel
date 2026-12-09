'use strict';
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {classify,TIMEOUT_MS,MAX_OUTPUT}=require('./github-historical-sandbox-v7159.cjs');
const {TARGET}=require('./github-deterministic-fixture-v7160.cjs');
const {compare,extract:extractFinal}=require('./github-deterministic-sandbox-v7160.cjs');
const {extract,compareArms}=require('./github-transcript-saturation-v7164.cjs');
const PRELOAD=path.join(__dirname,'github-saturated-transcript-v7164.cjs');
function run(mode){
 const env={...process.env,PALACO_FIXTURE_MODE:mode};delete env.NODE_OPTIONS;delete env.NODE_PATH;
 const start=process.hrtime.bigint();
 const r=spawnSync(process.execPath,['--require',PRELOAD,TARGET],{env,encoding:'utf8',timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
 const elapsed_ns=Number(process.hrtime.bigint()-start),stderr=r.stderr||'';
 const arm={...classify(r,elapsed_ns),transcript:extractFinal(stderr)};
 try{return {...arm,...extract(stderr),prefix_error:null};}
 catch(e){return {...arm,prefixes:[],terminal:null,prefix_error:e.message};}
}
if(require.main===module){
 const a=run('native'),b=run('experimental'),full=compare(a,b),partial=compareArms(a,b);
 const valid=!a.prefix_error&&!b.prefix_error&&partial.all_common_anchors_match;
 const complete=valid&&partial.complete_transcript_possible&&full.matching_complete_eligible_primitive_transcript;
 console.log(JSON.stringify({full,partial,native_prefix_error:a.prefix_error,experimental_prefix_error:b.prefix_error,
  prefix_comparison_valid:valid,complete_comparison:complete,authorization:'DENY',release_approved:false},null,2));
 if(!complete)process.exitCode=1;
}
module.exports={run};
