'use strict';
// Separate process, bounded IPC and wall-time deadline; not an OS security sandbox.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),path=require('node:path');
const {spawnSync}=require('node:child_process'),{performance}=require('node:perf_hooks');
const G=require('./github-recursive-resource-governance-v7212.cjs');
const LIMITS=Object.freeze({wall_ms:30000,old_space_mib:256,semi_space_mib:16,output_bytes:65536,anchor_bytes:4096});
const KEYS=Object.freeze(['bundle_sha256','policy_sha256','catalog_sha256','root_sha256','excluded_roles_sha256','group_pins_sha256']);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain runtime record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected runtime fields');}
function normalizeAnchors(a){
 exact(a,KEYS);const out={};for(const k of KEYS){const d=Object.getOwnPropertyDescriptor(a,k);assert.ok(d&&Object.hasOwn(d,'value')&&hex(d.value),'Invalid independent anchor');out[k]=d.value;}return out;
}
function runtimePolicyDigest(){return sha('PALACO-CITADEL-ISOLATED-RUNTIME-V7213\0'+JSON.stringify(LIMITS));}
function verifyIsolated(bytes,anchors,options={}){
 exact(options,Object.hasOwn(options,'timeout_ms')?['timeout_ms']:[]);
 const timeout=options.timeout_ms??LIMITS.wall_ms;
 assert.ok(Number.isSafeInteger(timeout)&&timeout>0&&timeout<=LIMITS.wall_ms,'Invalid wall-time budget');
 assert.equal(process.platform,'linux','Linux isolated runtime required');
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=G.LIMITS.bytes,'Evidence byte budget');
 const data=Buffer.from(bytes),a=normalizeAnchors(anchors);
 assert.equal(sha(data),a.bundle_sha256,'Independent bundle digest mismatch');
 assert.equal(a.policy_sha256,G.policyDigest(),'Resource policy mismatch');
 const header=Buffer.from(JSON.stringify(a)),size=Buffer.alloc(4);size.writeUInt32BE(header.length);
 assert.ok(header.length<=LIMITS.anchor_bytes,'Anchor byte budget');
 const started=performance.now();
 const child=spawnSync(process.execPath,['--max-old-space-size='+LIMITS.old_space_mib,'--max-semi-space-size='+LIMITS.semi_space_mib,path.join(__dirname,'github-isolated-runtime-worker-v7213.cjs')],{
  input:Buffer.concat([size,header,data]),cwd:__dirname,env:{LANG:'C',LC_ALL:'C'},shell:false,timeout,killSignal:'SIGKILL',maxBuffer:LIMITS.output_bytes,windowsHide:true,stdio:['pipe','pipe','pipe']
 });
 const elapsed=Math.ceil(performance.now()-started);
 if(child.error){const e=new Error(child.error.code==='ETIMEDOUT'?'Verification wall-time exceeded':child.error.code==='ENOBUFS'?'Verification output budget exceeded':'Verification process failed');e.code=child.error.code;throw e;}
 assert.ok(child.status===0&&child.signal===null,'Verification process rejected or terminated');
 assert.ok(elapsed<=timeout,'Verification wall-time exceeded');
 assert.ok(Buffer.isBuffer(child.stdout)&&child.stdout.length>0&&child.stdout.length<=LIMITS.output_bytes&&Buffer.isBuffer(child.stderr)&&child.stderr.length===0,'Unexpected worker output');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(child.stdout),out=JSON.parse(text);
 assert.equal(JSON.stringify(out)+'\n',text,'Non-exact worker output');exact(out,['schema','report','metrics']);
 assert.equal(out.schema,'palaco.citadel.isolated-runtime-worker/1');
 const r=out.report,m=out.metrics;assert.equal(r.schema,'palaco.citadel.verified-resource-governed-evidence/1');
 for(const k of ['bundle_sha256','policy_sha256','excluded_roles_sha256','group_pins_sha256'])assert.equal(r[k],a[k],'Worker anchor mismatch');
 assert.equal(r.catalog_sha256,a.catalog_sha256,'Worker catalog mismatch');assert.equal(r.root_sha256,a.root_sha256,'Worker root mismatch');
 assert.equal(r.evidence_bytes,data.length,'Worker evidence size mismatch');assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 for(const k of ['topology_verified','byte_ingress_verified','structural_preflight_verified','external_exclusion_binding_verified','external_group_pin_binding_verified'])assert.equal(r[k],true,'Worker verification incomplete');
 exact(m,['user_cpu_us','system_cpu_us','max_rss_kib','heap_limit_bytes','node_version']);
 for(const k of ['user_cpu_us','system_cpu_us','max_rss_kib','heap_limit_bytes'])assert.ok(Number.isSafeInteger(m[k])&&m[k]>=0,'Invalid worker metric');
 assert.equal(m.node_version,process.version,'Worker runtime version mismatch');assert.ok(m.heap_limit_bytes>0&&m.max_rss_kib>0,'Missing worker resource metrics');
 return Object.freeze({...r,schema:'palaco.citadel.verified-isolated-runtime/1',runtime_policy_sha256:runtimePolicyDigest(),wall_budget_ms:timeout,observed_wall_ms:elapsed,
 worker_metrics:Object.freeze({...m}),separate_process_verified:true,successful_exit_verified:true,wall_deadline_configured:true,v8_old_space_limit_configured:true,
 os_rss_limit_verified:false,hard_heap_limit_verified:false,cpu_time_limit_verified:false,os_sandbox_verified:false,independent_measurement_verified:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({LIMITS,runtimePolicyDigest,verifyIsolated});
