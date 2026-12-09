'use strict';
// Fixed diagnostic entrypoint: stdin only, bounded input, no raw evidence emitted.
const fs=require('node:fs'),assert=require('node:assert/strict');
const {MAX_FRAME,decode}=require('./github-context-transport-v7167.cjs');
const {captureContext}=require('./github-immutable-context-v7165.cjs');
const {fingerprint}=require('./github-exact-dependency-v7163.cjs');
const {assess}=require('./github-mutation-replay-v7166.cjs');
const {verifyPublicationReceipts}=require('./github-receipt-witness-history-checkpoint-publication-receipts.cjs');
function readBounded(){
 const parts=[];let total=0;const chunk=Buffer.alloc(65536);
 for(;;){const n=fs.readSync(0,chunk,0,chunk.length,null);if(!n)break;total+=n;assert.ok(total<=MAX_FRAME,'Transport frame budget');parts.push(Buffer.from(chunk.subarray(0,n)));}
 return Buffer.concat(parts,total);
}
function execute(bytes,frameSha,expectedOutput){
 assert.match(expectedOutput,/^[a-f0-9]{64}$/);
 const {args,input_sha256,frame_sha256}=decode(bytes,frameSha),snapshot=captureContext(args);
 try{
  const original=verifyPublicationReceipts(...args),output_sha256=fingerprint(original).sha256;
  assert.equal(output_sha256,expectedOutput,'Cross-process original output differs');
  assert.equal(fingerprint(args).sha256,input_sha256,'Cross-process original input changed');
  const result=assess(snapshot,original,a=>verifyPublicationReceipts(...a));
  return {schema:'palaco.citadel.cross-process-mutation/1',frame_sha256,input_sha256,output_sha256,
   ...result,authorization:'DENY',release_approved:false};
 }finally{snapshot.close();}
}
if(require.main===module){
 try{assert.equal(process.argv.length,4);const r=execute(readBounded(),process.argv[2],process.argv[3]);process.stdout.write(JSON.stringify(r)+'\n');if(!r.all_expected)process.exitCode=1;}
 catch{process.stderr.write('Cross-process diagnostic refused or incomplete\n');process.exitCode=1;}
}
module.exports={execute};
