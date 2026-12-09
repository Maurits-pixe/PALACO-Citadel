'use strict';
const assert=require('node:assert/strict'),path=require('node:path'),Module=require('node:module');
const {createExecutionObserver}=require('./github-execution-observer-v7168.cjs');
const TARGET=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const VERIFIER=path.join(__dirname,'github-receipt-witness-history-checkpoint-publication-receipts.cjs');
function install(){
 assert.equal(path.resolve(process.argv[1]),TARGET,'Test target only');
 const o=createExecutionObserver({emit:r=>{process.stderr.write('[execution-evidence-v7168] '+JSON.stringify(r)+'\n');if(r.failed_contexts)process.exitCode=1;}});
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 Module._extensions['.cjs']=function(module,filename){const r=previous(module,filename);if(filename===VERIFIER)module.exports.verifyPublicationReceipts=o.wrap(module.exports.verifyPublicationReceipts);return r;};
 process.on('exit',()=>{const r=o.report();if(r.matched_contexts!==4||r.execution_continuity.count!==4)process.exitCode=1;});
}
if(process.execArgv.some(x=>x.endsWith('github-execution-preload-v7168.cjs'))&&require.main!==module)install();
module.exports={install};
