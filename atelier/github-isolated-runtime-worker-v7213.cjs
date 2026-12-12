'use strict';
// No command-line evidence, no shell, no remote access or writes by this worker.
const fs=require('node:fs'),assert=require('node:assert/strict'),v8=require('node:v8');
const G=require('./github-recursive-resource-governance-v7212.cjs');
const {LIMITS}=require('./github-isolated-runtime-v7213.cjs');
function readExact(n){const b=Buffer.alloc(n);let off=0;while(off<n){const k=fs.readSync(0,b,off,n-off,null);assert.ok(k>0,'Truncated frame');off+=k;}return b;}
function main(){
 const n=readExact(4).readUInt32BE();assert.ok(n>0&&n<=LIMITS.anchor_bytes,'Anchor byte budget');
 const header=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(readExact(n)),anchors=JSON.parse(header);assert.equal(JSON.stringify(anchors),header,'Non-exact anchor encoding');
 const chunks=[];let total=0;
 for(;;){const b=Buffer.allocUnsafe(Math.min(65536,G.LIMITS.bytes-total+1)),k=fs.readSync(0,b,0,b.length,null);if(k===0)break;total+=k;assert.ok(total<=G.LIMITS.bytes,'Evidence byte budget');chunks.push(b.subarray(0,k));}
 const report=G.verifyBundle(Buffer.concat(chunks,total),anchors),u=process.resourceUsage();
 const metrics={user_cpu_us:u.userCPUTime,system_cpu_us:u.systemCPUTime,max_rss_kib:u.maxRSS,heap_limit_bytes:v8.getHeapStatistics().heap_size_limit,node_version:process.version};
 const out=Buffer.from(JSON.stringify({schema:'palaco.citadel.isolated-runtime-worker/1',report,metrics})+'\n');assert.ok(out.length<=LIMITS.output_bytes,'Output byte budget');
 fs.writeFileSync(1,out);
}
try{main();}catch{process.exitCode=1;fs.writeFileSync(2,'Verification rejected\n');}
