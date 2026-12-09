'use strict';
const assert=require('node:assert/strict'),path=require('node:path'),Module=require('node:module');
const {createReplayObserver}=require('./github-immutable-context-v7165.cjs');
const TARGET=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const VERIFIER=path.join(__dirname,'github-receipt-witness-history-checkpoint-publication-receipts.cjs');
function install(){
 assert.equal(path.resolve(process.argv[1]),TARGET,'Test target only');
 const observer=createReplayObserver({emit:r=>{
  process.stderr.write('[detached-context-v7165] '+JSON.stringify(r)+'\n');
  if(r.divergences)process.exitCode=1;
 }});
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 Module._extensions['.cjs']=function(module,filename){
  const result=previous(module,filename);
  if(filename===VERIFIER)module.exports.verifyPublicationReceipts=observer.wrap(module.exports.verifyPublicationReceipts);
  return result;
 };
 return observer;
}
if(process.execArgv.some(x=>x.endsWith('github-immutable-context-preload-v7165.cjs'))&&require.main!==module)install();
module.exports={install};
