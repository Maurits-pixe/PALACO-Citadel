'use strict';
// v7.97 single candidate SHA, full original test coverage via source-exact bounded shards.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=__dirname,src=fs.readFileSync(path.join(root,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const digest=x=>crypto.createHash('sha256').update(x).digest('hex');
const names=[...src.matchAll(/test\('([^']+)'/g)].map(x=>x[1]);
const anchors={
 base:"test('v7.46 separately signed entire original witness history remains HOLD/DENY'",
 early:'const {entryFor:v57Entry,entryHash:v57Hash,verifyContinuity:v57Verify}=',
 p57:'const {entryFor:v63Entry,entryHash:v63Hash,verifyContinuity:v63Verify}=',
 p63:'const {entryFor:v66Entry,entryHash:v66Hash,verifyContinuity:v66Verify}=',
 p66:'const {entryFor:v69Entry,entryHash:v69Hash,verifyContinuity:v69Verify}=',
 p69:'const {entryFor:v72Entry,entryHash:v72Hash,verifyContinuity:v72Verify}=',
 p72:'const {entryFor:v75Entry,entryHash:v75Hash,verifyContinuity:v75Verify}=',
 p75:'const {verifyWitnessContinuityCheckpoint:v76Verify',
 p76:'const {verifyCheckpointWitness:v77Verify'
};
const g=(key,versions,cut,expected)=>({key,versions,cut,expected});
const plan=[
g('original',['original'],'base',6),g('v46',[46],'early',5),
g('v47to56',[47,48,49,50,51,52,53,54,55,56],'early',51),
g('v57',[57],'p57',5),g('v58to62',[58,59,60,61,62],'p57',25),
g('v63',[63],'p63',5),
...[64,65].map(x=>g('v'+x,[x],'p63',5)),
...[66,67,68].map(x=>g('v'+x,[x],'p66',5)),
...[69,70,71].map(x=>g('v'+x,[x],'p69',5)),
...[72,73,74].map(x=>g('v'+x,[x],'p72',5)),
...[1,2,3,4,5].map(x=>({...g('v75case'+x,[75],'p75',1),caseIndex:x})),
g('v76',[76],'p76',5),g('v77',[77],'all',5)];
assert.equal(names.length,167,'Must preserve 167 original cases');
assert.equal(new Set(names).size,167,'Duplicate original case');
assert.equal(plan.length,24,'Expected 24 independent scopes');
function chosen(entry){
 const all=names.filter(n=>{const m=/^v7\.(\d+) /.exec(n);return entry.versions.includes(m?Number(m[1]):'original');});
 const selected=entry.caseIndex===undefined?all:[all[entry.caseIndex-1]];
 assert.equal(selected.length,entry.expected,'Selected case count differs: '+entry.key);
 assert.ok(selected.every(Boolean),'Undefined original case');
 return selected;
}
const unique=new Set(plan.flatMap(chosen));
assert.equal(unique.size,167,'Scope gaps or overlapping tests');
assert.ok(names.every(x=>unique.has(x)),'Original test not covered');
function clip(entry){
 if(entry.cut==='all')return src;
 const marker=anchors[entry.cut];assert.ok(marker,'Unknown original source cut');
 const at=src.indexOf(marker);
 assert.ok(at>10000&&src.indexOf(marker,at+1)===-1,'Missing or ambiguous source cut');
 return src.slice(0,at);
}
const scope=key=>{const entry=plan.find(x=>x.key===key);assert.ok(entry,'Unknown original case scope '+key);return entry;};
const generated=key=>path.join(root,'.generated-v797-'+key+'.test.cjs');
const metadata=key=>path.join(root,'.generated-v797-'+key+'.json');
const tap=key=>path.join(root,'.generated-v797-'+key+'.tap');
function prepare(key){
 const e=scope(key),selected=chosen(e),prefix=clip(e);
 const available=[...prefix.matchAll(/test\('([^']+)'/g)].map(x=>x[1]);
 assert.ok(selected.every(x=>available.includes(x)),'Proof source prefix missing selected case');
 assert.equal(new Set(available).size,available.length);
 fs.writeFileSync(generated(key),prefix);
 const esc=n=>n.replace(/[^A-Za-z0-9 ]/g,ch=>'\\'+ch);
 const info={key,source_sha256:digest(src),prefix_sha256:digest(prefix),
  selected,pattern:'^(?:'+selected.map(esc).join('|')+')$',count:selected.length,
  publication:'DENY',release_approved:false};
 fs.writeFileSync(metadata(key),JSON.stringify(info));
 process.stdout.write(info.pattern+'\n');
}
function context(){
 const sha=process.env.GITHUB_SHA,runId=process.env.GITHUB_RUN_ID,attempt=process.env.GITHUB_RUN_ATTEMPT;
 assert.match(sha||'',/^[a-f0-9]{40}$/,'Missing immutable GitHub candidate SHA');
 assert.match(runId||'',/^[1-9][0-9]*$/,'Missing GitHub workflow run identity');
 assert.match(attempt||'',/^[1-9][0-9]*$/,'Missing GitHub workflow run attempt');
 return {github_sha:sha,github_run_id:runId,github_run_attempt:attempt};
}
function validate(key){
 const e=scope(key),info=JSON.parse(fs.readFileSync(metadata(key),'utf8'));
 assert.equal(info.source_sha256,digest(src),'Original file mutated');
 assert.equal(info.prefix_sha256,digest(fs.readFileSync(generated(key))),'Generated source mutated');
 assert.deepEqual(info.selected,chosen(e),'Original case scope altered');
 const body=fs.readFileSync(tap(key),'utf8');
 const lines=body.split(/\r?\n/);
 const passed=lines.map(x=>/^ok \d+ - (.+)$/.exec(x.trim())).filter(Boolean).map(m=>m[1]);
 assert.deepEqual(passed,info.selected,'Actual executed TAP test names differ');
 const counts={};
 for(const line of lines){const match=/^# (tests|pass|fail|skipped) (\d+)$/.exec(line.trim());if(match)counts[match[1]]=Number(match[2]);}
 assert.deepEqual(counts,{tests:info.count,pass:info.count,fail:0,skipped:0},'Actual TAP totals do not match expected');
 const provenance=context();
 const result={...provenance,key,source_sha256:info.source_sha256,prefix_sha256:info.prefix_sha256,
  original_names:info.selected,executed:info.count,passed:info.count,
  failed:0,skipped:0,tap_sha256:digest(body),release_approved:false,go13:'DRAFT / HOLD / DENY'};
 fs.mkdirSync(path.join(root,'.v797-receipts'),{recursive:true});
 fs.writeFileSync(path.join(root,'.v797-receipts',key+'.json'),JSON.stringify(result));
 process.stdout.write(JSON.stringify({key,executed:info.count,decision:'HOLD'})+'\n');
}
function aggregate(folder){
 const provenance=context();
 const receipts=[];
 for(const e of plan){
  const receipt=JSON.parse(fs.readFileSync(path.join(folder,e.key+'.json'),'utf8'));
  assert.equal(receipt.key,e.key);
  assert.equal(receipt.github_sha,provenance.github_sha,'Receipt was generated by another commit');
  assert.equal(receipt.github_run_id,provenance.github_run_id,'Receipt was generated by another workflow execution');
  assert.equal(receipt.github_run_attempt,provenance.github_run_attempt,'Receipt was generated by another workflow attempt');
  assert.equal(receipt.source_sha256,digest(src),'Source hash differs between job receipts');
  assert.equal(receipt.prefix_sha256,digest(clip(e)),'Source prefix not original');
  assert.deepEqual(receipt.original_names,chosen(e),'Executed source names not identical');
  assert.equal(receipt.executed,e.expected);assert.equal(receipt.passed,e.expected);
  assert.equal(receipt.failed,0);assert.equal(receipt.skipped,0);
  assert.match(receipt.tap_sha256,/^[a-f0-9]{64}$/);
  assert.equal(receipt.release_approved,false);
  assert.equal(receipt.go13,'DRAFT / HOLD / DENY');
  receipts.push(receipt);
 }
 assert.equal(receipts.length,24);
 assert.equal(receipts.reduce((v,r)=>v+r.executed,0),167);
 process.stdout.write(JSON.stringify({source_sha256:digest(src),shards:24,
  original_cases_tested:167,sharded_single_commit_coverage:true,
  github_sha:provenance.github_sha,github_run_id:provenance.github_run_id,
  github_run_attempt:provenance.github_run_attempt,
  single_process_full_history_verified:false,
  go13:'DRAFT / HOLD / DENY',release_approved:false},null,2)+'\n');
}
const [mode,arg]=process.argv.slice(2);
if(mode==='plan')process.stdout.write(JSON.stringify({shards:plan.map(x=>x.key),count:167,source_sha256:digest(src)})+'\n');
else if(mode==='prepare')prepare(arg);
else if(mode==='validate')validate(arg);
else if(mode==='aggregate')aggregate(arg);
else throw Error('Explicit plan/prepare/validate/aggregate command required');
