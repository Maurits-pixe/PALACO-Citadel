'use strict';
// v7.100: fail-closed verification for ONE unpartitioned original 167-case TAP run.
// Only a completed authentic 167/167 source-original execution may return PASS.
const fs=require('node:fs'),path=require('node:path');
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const root=__dirname;
const sourceFile=path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs');
const source=fs.readFileSync(sourceFile,'utf8');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const original=[...source.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
assert.equal(original.length,167,'Original proof suite must have 167 tests');
assert.equal(new Set(original).size,167,'Original proof test names must be distinct');
const suites=new Set(original.map(n=>{const m=/^v7\.(\d+) /.exec(n);return m?m[1]:'original';}));
assert.equal(suites.size,33,'Baseline and version stages v7.46–v7.77 must remain present');
function validate(text){
 assert.equal(typeof text,'string','Expected original TAP transcript');
 assert.ok(text.length>0&&Buffer.byteLength(text,'utf8')<=32*1024*1024,'TAP transcript missing or exceeds bounded size');
 const lines=text.split(/\r?\n/);
 const nonempty=lines.map((value,index)=>({value:value.trim(),index})).filter(x=>x.value.length>0);
 assert.equal(nonempty[0]?.value,'TAP version 13','Original TAP v13 header missing');
 const passed=[],failed=[],totals={},plans=[],footers=[];
 let startedResults=false,footerStarted=false;
 for(let lineIndex=0;lineIndex<lines.length;lineIndex++){
  const clean=lines[lineIndex].trim();
  if(clean==='TAP version 13'&&lineIndex!==nonempty[0].index)
   throw Error('Repeated TAP version declaration');
  let hit=/^1\.\.(\d+)$/.exec(clean);
  if(hit){
   assert.ok(!footerStarted,'TAP plan must precede summary footer');
   plans.push({count:Number(hit[1]),lineIndex});continue;
  }
  if(/^\d+\.\.\d+$/.test(clean))throw Error('Noncanonical TAP plan');
  hit=/^ok ([1-9]\d*) - (.+)$/.exec(clean);
  if(hit){
   assert.ok(!footerStarted,'Test result appears after TAP summary');
   startedResults=true;passed.push({ordinal:Number(hit[1]),name:hit[2]});continue;
  }
  hit=/^not ok ([1-9]\d*) - (.+)$/.exec(clean);
  if(hit){
   assert.ok(!footerStarted,'Failed test result appears after summary');
   startedResults=true;failed.push({ordinal:Number(hit[1]),name:hit[2]});continue;
  }
  if(/^(?:not )?ok\b/.test(clean)&&!clean.startsWith('#'))
   throw Error('Noncanonical TAP test result');
  hit=/^# (tests|pass|fail|skipped|cancelled|todo) (\d+)$/.exec(clean);
  if(hit){
   footerStarted=true;footers.push(lineIndex);
   assert.ok(!Object.hasOwn(totals,hit[1]),'Repeated TAP footer: '+hit[1]);
   totals[hit[1]]=Number(hit[2]);
  }
 }
 assert.equal(plans.length,1,'Expected exactly one complete TAP plan');
 assert.equal(plans[0].count,167,'TAP plan must declare exactly 167 tests');
 assert.ok(startedResults&&plans[0].lineIndex>0,'Missing original TAP test results');
 assert.ok(footers.length===6&&footers.every(x=>x>plans[0].lineIndex),
  'TAP footer must contain six summary counters after plan');
 const terminal=nonempty.filter(x=>x.index>=plans[0].lineIndex).map(x=>x.value);
 assert.equal(terminal.length,9,'TAP footer must terminate after plan, seven counters and duration');
 assert.equal(terminal[0],'1..167','TAP plan must be terminal to original test execution');
 const expectedTerminal=[
  '# tests 167','# suites 0','# pass 167','# fail 0',
  '# cancelled 0','# skipped 0','# todo 0'
 ];
 assert.deepEqual(terminal.slice(1,8),expectedTerminal,
  'TAP footer order or values differ from canonical Node.js original source result');
 const duration=/^# duration_ms (\\d+(?:\\.\\d+)?)$/.exec(terminal[8]);
 assert.ok(duration,'Missing canonical terminal TAP duration');
 assert.ok(Number.isFinite(Number(duration[1]))&&Number(duration[1])>0,
  'Invalid original TAP duration');
 assert.equal(failed.length,0,'Unsharded original proof TAP has failed cases');
 assert.equal(passed.length,167,'Unsharded original proof TAP did not execute all 167 cases');
 assert.deepEqual(passed.map(x=>x.ordinal),Array.from({length:167},(_,i)=>i+1),'Original TAP test ordinals are not complete');
 assert.deepEqual(passed.map(x=>x.name),original,'Original TAP test order or names differ from immutable source');
 assert.deepEqual(totals,{tests:167,pass:167,fail:0,cancelled:0,skipped:0,todo:0},
  'TAP footer must account for exactly 167 original successful cases with no skipped/cancelled tests');
 return {schema:'palaco.citadel.atelier.unpartitioned-proof-regression/1',
  original_source_sha256:sha(source),tap_sha256:sha(text),
  test_cases:167,passed:167,failed:0,skipped:0,cancelled:0,todo:0,
  unpartitioned_original_run_verified:true,
  go13:'DRAFT / HOLD / DENY',release_approved:false};
}
function run(){
 const mode=process.argv[2];
 if(mode==='preflight'){
  process.stdout.write(JSON.stringify({
   original_source_sha256:sha(source),declarations:original.length,
   version_groups:suites.size,execution_pass_attested:false,
   release_approved:false,go13:'DRAFT / HOLD / DENY'
  })+'\n');return;
 }
 if(mode==='validate'){
  const file=process.argv[3];
  assert.ok(file&&file!=='-'&&path.isAbsolute(file),'Explicit absolute original TAP path required');
  assert.ok(fs.statSync(file).size<=32*1024*1024,'TAP transcript file exceeds limit');
  const result=validate(fs.readFileSync(file,'utf8'));
  process.stdout.write(JSON.stringify(result,null,2)+'\n');return;
 }
 throw Error('Explicit preflight or validate <absolute-TAP-path> required');
}
if(require.main===module)run();
module.exports={validate};
