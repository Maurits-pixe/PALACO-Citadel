'use strict';
const assert=require('node:assert/strict'),path=require('node:path'),Module=require('node:module');
const {createProvenanceObserver}=require('./github-provenance-observer-v7169.cjs');
const TARGET=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs'),VERIFIER=path.join(__dirname,'github-receipt-witness-history-checkpoint-publication-receipts.cjs');
function install(){
 assert.equal(path.resolve(process.argv[1]),TARGET,'Test target only');
 const o=createProvenanceObserver({emit:r=>{process.stderr.write('[dependency-provenance-v7169] '+JSON.stringify(r)+'\n');if(r.failed_contexts)process.exitCode=1;}});
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 Module._extensions['.cjs']=function(module,file){const r=previous(module,file);if(file===VERIFIER)module.exports.verifyPublicationReceipts=o.wrap(module.exports.verifyPublicationReceipts);return r;};
 process.on('exit',()=>{if(o.report().matched_contexts!==4)process.exitCode=1;});
}
if(process.execArgv.some(x=>x.endsWith('github-provenance-preload-v7169.cjs'))&&require.main!==module)install();
module.exports={install};
