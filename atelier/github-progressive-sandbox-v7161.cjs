'use strict';
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {classify,TIMEOUT_MS,MAX_OUTPUT}=require('./github-historical-sandbox-v7159.cjs');
const {TARGET}=require('./github-deterministic-fixture-v7160.cjs');
const {compare,extract:extractFinal}=require('./github-deterministic-sandbox-v7160.cjs');
const {extract,comparePrefixes}=require('./github-progressive-prefix-v7161.cjs');
const PRELOAD=path.join(__dirname,'github-progressive-transcript-v7161.cjs');
function run(mode){
 const env={...process.env,PALACO_FIXTURE_MODE:mode};delete env.NODE_OPTIONS;delete env.NODE_PATH;
 const start=process.hrtime.bigint();
 const r=spawnSync(process.execPath,['--require',PRELOAD,TARGET],{env,encoding:'utf8',timeout:TIMEOUT_MS,killSignal:'SIGKILL',maxBuffer:MAX_OUTPUT});
 const elapsed_ns=Number(process.hrtime.bigint()-start),stderr=r.stderr||'';
 const arm={...classify(r,elapsed_ns),transcript:extractFinal(stderr)};
 try{return {...arm,prefixes:extract(stderr),prefix_error:null};}
 catch(e){return {...arm,prefixes:[],prefix_error:e.message};}
}
if(require.main===module){
 const a=run('native'),b=run('experimental'),full=compare(a,b),partial=comparePrefixes(a.prefixes,b.prefixes);
 const valid=!a.prefix_error&&!b.prefix_error&&partial.all_common_anchors_match;
 console.log(JSON.stringify({full,partial,native_prefix_error:a.prefix_error,experimental_prefix_error:b.prefix_error,
  prefix_comparison_valid:valid,authorization:'DENY',release_approved:false},null,2));
 if(!valid||!full.matching_complete_eligible_primitive_transcript)process.exitCode=1;
}
module.exports={run};
