'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {FILES,CENTRAL,derive,verifyCoverage,readers}=require('./github-ci-coverage-v7154.cjs');
const {readBaseline,readCandidate}=readers(process.env.PALACO_CI_BASELINE);
const model=derive(readBaseline);
function change(file,fn){return p=>p===file?Buffer.from(fn(readCandidate(p).toString('utf8'))):readCandidate(p);}
test('v7.154 exact historical coverage and unchanged original files',()=>{
 const r=verifyCoverage(readBaseline,readCandidate);
 assert.equal(r.test_files,32);assert.equal(r.source_checks,17);assert.equal(r.historical_path_filters,65);
 assert.equal(r.unchanged_file_digests.length,49);assert.equal(r.execution_verified,false);assert.equal(r.authorization,'DENY');
});
test('v7.154 rejects a missing historical test argument',()=>assert.throws(()=>verifyCoverage(readBaseline,change(CENTRAL,s=>s.replace(' '+model.tests[0],''))),/Workflow drift/));
test('v7.154 rejects a removed source check',()=>assert.throws(()=>verifyCoverage(readBaseline,change(CENTRAL,s=>s.replace(model.commands[0]+'\n',''))),/Workflow drift/));
test('v7.154 rejects a removed historical path filter',()=>assert.throws(()=>verifyCoverage(readBaseline,change(CENTRAL,s=>s.replace("      - '"+model.filters[0]+"'\n",''))),/Workflow drift/));
test('v7.154 rejects a weakened original test file',()=>assert.throws(()=>verifyCoverage(readBaseline,change(model.tests[0],s=>s+'\n// drift')), /Historical file drift/));
test('v7.154 rejects modified original source',()=>assert.throws(()=>verifyCoverage(readBaseline,change(model.sources[0],s=>s+'\n// drift')), /Historical file drift/));
test('v7.154 rejects disabled historical manual workflow',()=>assert.throws(()=>verifyCoverage(readBaseline,change(FILES[0],s=>s.replace('  workflow_dispatch:\n',''))),/Workflow drift/));
test('v7.154 rejects continue-on-error injection',()=>assert.throws(()=>verifyCoverage(readBaseline,change(CENTRAL,s=>s.replace('    timeout-minutes: 10','    timeout-minutes: 10\n    continue-on-error: true'))),/Workflow drift/));
test('v7.154 rejects modified timeout',()=>assert.throws(()=>verifyCoverage(readBaseline,change(CENTRAL,s=>s.replace('timeout-minutes: 10','timeout-minutes: 60'))),/Workflow drift/));
test('v7.154 rejects substituted baseline checkout pin',()=>assert.throws(()=>verifyCoverage(readBaseline,change(CENTRAL,s=>s.replace('284ea6d1242f42550e71a4a327156185d4705ca0','0'.repeat(40)))),/Workflow drift/));
