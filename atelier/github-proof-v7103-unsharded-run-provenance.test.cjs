'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {verifyEvidence,PIN}=require('./github-proof-v7103-unsharded-run-provenance.cjs');
const original=fs.readFileSync(path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),'utf8');
const names=[...original.matchAll(/test\('([^']+)'/g)].map(m=>m[1]);
const job=()=>[{id:PIN.jobId,name:PIN.checkName,head_sha:PIN.sha,status:'completed',conclusion:'success',app:{slug:'github-actions'}}];
const log=()=>[
 'TAP version 13',
 ...names.map((n,i)=>'ok '+(i+1)+' - '+n),
 '1..167','# tests 167','# pass 167','# fail 0','# skipped 0',
 '"original_source_sha256": "'+PIN.sourceSha256+'",',
 '"unpartitioned_original_run_verified": true,',
 '"release_approved": false'
].join('\n');
test('v7.103 exact unsharded original proof source and GitHub receipt are independently verifiable',()=>{
 const r=verifyEvidence(job(),log());
 assert.equal(r.original_executions,167);assert.equal(r.unpartitioned_execution_reverified,true);
 assert.equal(r.release_approved,false);
});
test('v7.103 refuses green check on wrong commit or wrong job ID',()=>{
 assert.throws(()=>verifyEvidence([{...job()[0],head_sha:'f'.repeat(40)}],log()),/Wrong GitHub candidate revision/);
 assert.throws(()=>verifyEvidence([{...job()[0],id:5}],log()),/Wrong pinned GitHub job ID/);
});
test('v7.103 refuses incomplete or unsuccessful status and untrusted provider',()=>{
 assert.throws(()=>verifyEvidence([{...job()[0],status:'in_progress'}],log()),/not completed/);
 assert.throws(()=>verifyEvidence([{...job()[0],conclusion:'failure'}],log()),/not successful/);
 assert.throws(()=>verifyEvidence([{...job()[0],app:{slug:'third-party'}}],log()),/not GitHub Actions/);
});
test('v7.103 refuses missing original test despite forged 167-footer',()=>{
 assert.throws(()=>verifyEvidence(job(),log().replace('ok 9 - '+names[8]+'\n','')),/Executed original test names/);
});
test('v7.103 refuses missing proof verifier attestation and forged release decision',()=>{
 assert.throws(()=>verifyEvidence(job(),log().replace('"unpartitioned_original_run_verified": true,','"unpartitioned_original_run_verified": false,')),/attestation missing/);
 assert.throws(()=>verifyEvidence(job(),log().replace('"release_approved": false','"release_approved": true')),/must not authorize release/);
});
test('v7.103 refuses wrong original source anchor and missing single-file TAP plan',()=>{
 assert.throws(()=>verifyEvidence(job(),log().replace(PIN.sourceSha256,'0'.repeat(64))),/source hash/);
 assert.throws(()=>verifyEvidence(job(),log().replace('1..167\n','')),/single-process TAP plan/);
});
test('v7.103 refuses duplicated pinned checks even when both are green',()=>{
 assert.throws(()=>verifyEvidence([...job(),...job()],log()),/ambiguous pinned/);
});
