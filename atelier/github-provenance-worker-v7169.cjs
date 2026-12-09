'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict');
const {buildManifest,installGuard,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
function readBounded(){const parts=[];let total=0;const b=Buffer.alloc(65536);for(;;){const n=fs.readSync(0,b,0,b.length,null);if(!n)break;total+=n;assert.ok(total<=24*1024*1024,'Frame budget');parts.push(Buffer.from(b.subarray(0,n)));}return Buffer.concat(parts,total);}
if(require.main===module){
 try{
  assert.equal(process.argv.length,3);assert.ok(process.argv[2].length<=4096,'Challenge budget');
  const challenge=JSON.parse(process.argv[2]),bytes=readBounded(),manifest=buildManifest(process.env.PALACO_PROVENANCE_BASELINE);
  const guard=installGuard(manifest);
  try{
   const {execute}=require('./github-execution-worker-v7168.cjs'),receipt=execute(bytes,challenge);
   process.stdout.write(JSON.stringify(envelopeFor(receipt,guard.report()))+'\n');
  }finally{guard.restore();}
 }catch{process.stderr.write('Dependency provenance refused or incomplete\n');process.exitCode=1;}
}
