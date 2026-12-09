'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict');
const {buildManifest,installGuard,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
const {measureRuntime,runtimeEnvelope,validateRuntime}=require('./github-runtime-witness-v7170.cjs');
function readBounded(){const parts=[];let total=0;const b=Buffer.alloc(65536);for(;;){const n=fs.readSync(0,b,0,b.length,null);if(!n)break;total+=n;assert.ok(total<=24*1024*1024,'Frame budget');parts.push(Buffer.from(b.subarray(0,n)));}return Buffer.concat(parts,total);}
if(require.main===module){
 try{
  assert.equal(process.argv.length,3);assert.ok(process.argv[2].length<=8192,'Challenge budget');
  const {challenge,runtime}=JSON.parse(process.argv[2]);validateRuntime(runtime);
  assert.deepEqual(measureRuntime(),runtime,'Worker runtime mismatch before execution');
  const bytes=readBounded(),manifest=buildManifest(process.env.PALACO_PROVENANCE_BASELINE);
  // Bootstrap imports are outside the measured loader. Evict baseline dependencies
  // imported by the runtime evidence helper before installing the guard.
  for(const name of ['github-dependency-provenance-v7169.cjs','github-execution-evidence-v7168.cjs']){
   delete require.cache[require.resolve('./'+name)];
  }
  const guard=installGuard(manifest);
  let d;
  try{const {execute}=require('./github-execution-worker-v7168.cjs');const receipt=execute(bytes,challenge);d=envelopeFor(receipt,guard.report());}
  finally{guard.restore();}
  assert.deepEqual(measureRuntime(),runtime,'Worker runtime mismatch after execution');
  process.stdout.write(JSON.stringify(runtimeEnvelope(d,runtime))+'\n');
 }catch{process.stderr.write('Runtime provenance refused or incomplete\n');process.exitCode=1;}
}
