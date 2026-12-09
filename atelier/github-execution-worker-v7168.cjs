'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict');
const {measure,challengeFor,receiptFor}=require('./github-execution-evidence-v7168.cjs');
const MAX_FRAME=24*1024*1024;
function readBounded(){
 const parts=[];let total=0;const b=Buffer.alloc(65536);
 for(;;){const n=fs.readSync(0,b,0,b.length,null);if(!n)break;total+=n;assert.ok(total<=MAX_FRAME,'Frame budget');parts.push(Buffer.from(b.subarray(0,n)));}
 return Buffer.concat(parts,total);
}
function execute(bytes,challenge){
 assert.deepEqual(challenge,challengeFor(challenge),'Invalid challenge');
 assert.equal(measure().source_sha256,challenge.source_sha256,'Pre-execution source mismatch');
 const {execute:original}=require('./github-context-worker-v7167.cjs');
 const result=original(bytes,challenge.frame_sha256,challenge.output_sha256);
 assert.equal(measure().source_sha256,challenge.source_sha256,'Post-execution source mismatch');
 return receiptFor(challenge,result);
}
if(require.main===module){
 try{assert.equal(process.argv.length,3);assert.ok(process.argv[2].length<=4096,'Challenge budget');
  const challenge=JSON.parse(process.argv[2]),r=execute(readBounded(),challenge);process.stdout.write(JSON.stringify(r)+'\n');
 }catch{process.stderr.write('Execution evidence refused or incomplete\n');process.exitCode=1;}
}
module.exports={execute};
