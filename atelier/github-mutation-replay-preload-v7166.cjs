'use strict';
const assert=require('node:assert/strict'),path=require('node:path'),Module=require('node:module');
const {createObserver}=require('./github-mutation-replay-v7166.cjs');
const TARGET=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const VERIFIER=path.join(__dirname,'github-receipt-witness-history-checkpoint-publication-receipts.cjs');
function install(){
 assert.equal(path.resolve(process.argv[1]),TARGET,'Test target only');
 const observer=createObserver({emit:r=>{
  process.stderr.write('[mutation-replay-v7166] '+JSON.stringify(r)+'\n');
  if(r.failed_contexts)process.exitCode=1;
 }});
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 Module._extensions['.cjs']=function(module,filename){
  const result=previous(module,filename);
  if(filename===VERIFIER)module.exports.verifyPublicationReceipts=observer.wrap(module.exports.verifyPublicationReceipts);
  return result;
 };
 process.on('exit',()=>{const r=observer.report();if(r.complete_contexts!==4)process.exitCode=1;});
}
if(process.execArgv.some(x=>x.endsWith('github-mutation-replay-preload-v7166.cjs'))&&require.main!==module)install();
module.exports={install};
