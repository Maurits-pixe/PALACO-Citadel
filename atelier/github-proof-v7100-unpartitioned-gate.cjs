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
 const passed=[],failed=[],totals={};
 for(const line of lines){
  let hit=/^ok ([1-9]\d*) - (.+)$/.exec(line.trim());
  if(hit){passed.push({ordinal:Number(hit[1]),name:hit[2]});continue;}
  hit=/^not ok ([1-9]\d*) - (.+)$/.exec(line.trim());
  if(hit){failed.push({ordinal:Number(hit[1]),name:hit[2]});continue;}
  hit=/^# (tests|pass|fail|skipped|cancelled|todo) (\d+)$/.exec(line.trim());
  if(hit){assert.ok(!Object.hasOwn(totals,hit[1]),'Repeated TAP footer: '+hit[1]);totals[hit[1]]=Number(hit[2]);}
 }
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
