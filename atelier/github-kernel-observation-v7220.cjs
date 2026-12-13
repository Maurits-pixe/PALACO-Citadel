'use strict';
// Bounded read-only acquisition. Repeated samples are not an atomic kernel snapshot.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const R=require('./github-resource-recovery-v7216.cjs'),L=require('./github-resource-lifecycle-v7217.cjs'),C=require('./github-resource-custody-v7218.cjs'),CG=require('./github-cgroup-controls-v7215.cjs');
const DOMAIN='PALACO-CITADEL-KERNEL-OBSERVATION-V7220\0',MAX_SCAN=512,MAX_BYTES=512*1024,MAX_WINDOW_MS=5000;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),nameOk=x=>typeof x==='string'&&/^palaco-v7215-[a-f0-9]{32}$/.test(x);
const ident=s=>({dev:String(s.dev),ino:String(s.ino)});
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain observation record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected observation fields');}
function observationDigest(o){return hash('observation',o);}
function receiptDigest(r){return hash('receipt',r);}
function directory(d){
 assert.equal(typeof d,'string');assert.ok(fs.constants.O_NOFOLLOW,'POSIX storage required');
 const p=path.resolve(d),s=fs.lstatSync(p);assert.ok(s.isDirectory()&&!s.isSymbolicLink()&&(s.mode&0o077)===0,'Private directory required');return fs.realpathSync(p);
}
function stat(f){try{return fs.lstatSync(f,{bigint:true});}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function readExact(f,max){
 const s=stat(f);assert.ok(s&&s.isFile()&&s.nlink===1n&&s.size>0n&&s.size<=BigInt(max),'Invalid or oversized migration file');
 const fd=fs.openSync(f,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const a=fs.fstatSync(fd,{bigint:true});assert.ok(a.isFile()&&a.nlink===1n&&a.size>0n&&a.size<=BigInt(max),'Invalid file descriptor');
  const bytes=Buffer.alloc(Number(a.size));let off=0;while(off<bytes.length){const n=fs.readSync(fd,bytes,off,bytes.length-off,off);assert.ok(n>0,'Truncated migration file');off+=n;}
  const b=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(f,{bigint:true});assert.equal(b.nlink,1n);assert.equal(last.nlink,1n);
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){assert.equal(s[k],a[k],'File changed before read');assert.equal(a[k],b[k],'File changed during read');assert.equal(a[k],last[k],'File path changed');}
  return bytes;
 }finally{fs.closeSync(fd);}
}
function syncDir(d){const fd=fs.openSync(d,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}


function readSmall(file,max=4096){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{const b=Buffer.alloc(max+1);let n=0;while(n<b.length){const k=fs.readSync(fd,b,n,b.length-n,null);if(!k)break;n+=k;}assert.ok(n<=max,'Kernel control byte budget');return new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(0,n)).trim();}finally{fs.closeSync(fd);}
}

function enumerate(dir,fn){
 const d=fs.opendirSync(dir);let n=0;
 try{for(let e;(e=d.readSync())!==null;){assert.ok(++n<=MAX_SCAN,'Observation directory scan budget');fn(e.name);}}finally{d.closeSync();}
}
function parentFor(p){
 const parent=CG.checkParent(p.delegated_parent);
 assert.equal(readSmall('/proc/sys/kernel/random/boot_id',128),p.boot_id,'Linux boot identity mismatch');
 const s=fs.lstatSync(parent,{bigint:true});assert.ok(s.isDirectory()&&!s.isSymbolicLink(),'Invalid parent directory');assert.deepEqual(ident(s),p.parent_identity,'Delegated parent identity mismatch');return parent;
}
function lockState(dir,name){
 const s=stat(path.join(dir,name));if(!s)return null;
 assert.ok(s.isFile()&&s.nlink===1n,'Invalid observation lock');
 return {...ident(s),size:String(s.size),mtime_ns:String(s.mtimeNs),ctime_ns:String(s.ctimeNs)};
}
function sample(dir,history){
 const p=history.policy,parent=parentFor(p),before=R.recover({directory:dir,trust:history});
 const journalLock=lockState(dir,R.LOCK),lifecycleLock=lockState(dir,L.LOCK);
 assert.equal(before.writer_lock_present,!!journalLock,'Journal lock observation changed');
 const groups=[],creation_receipts=[];
 enumerate(parent,n=>{
  if(!nameOk(n))return;
  const f=path.join(parent,n),a=fs.lstatSync(f,{bigint:true});assert.ok(a.isDirectory()&&!a.isSymbolicLink(),'Invalid candidate group');
  assert.equal(fs.statfsSync(f).type,0x63677270,'Candidate cgroup filesystem mismatch');
  const lines=readSmall(path.join(f,'cgroup.events'),4096).split('\n').filter(l=>/^populated [01]$/.test(l));assert.equal(lines.length,1,'Missing or ambiguous populated state');
  const b=fs.lstatSync(f,{bigint:true});assert.deepEqual(ident(a),ident(b),'Group identity changed');
  groups.push({group_name:n,group_identity:ident(a),populated:lines[0]==='populated 1'});
 });
 enumerate(dir,n=>{
  if(!n.startsWith('lifecycle-')||n===L.LOCK)return;
  assert.ok(/^lifecycle-palaco-v7215-[a-f0-9]{32}\.json$/.test(n),'Unexpected lifecycle receipt filename');
  const group_name=n.slice(10,-5),raw=readExact(path.join(dir,n),16384),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),receipt=JSON.parse(text);
  assert.equal(JSON.stringify(receipt),text,'Non-exact creation receipt');
  assert.equal(receipt.group_name,group_name,'Receipt filename identity mismatch');
  creation_receipts.push({group_name,receipt,receipt_sha256:L.receiptDigest(receipt)});
 });
 const after=R.recover({directory:dir,trust:history});
 assert.equal(after.head_sha256,before.head_sha256,'Journal head changed');
 assert.deepEqual(lockState(dir,R.LOCK),journalLock,'Journal lock changed');assert.deepEqual(lockState(dir,L.LOCK),lifecycleLock,'Lifecycle lock changed');
 assert.equal(after.writer_lock_present,!!journalLock,'Journal lock observation changed');parentFor(p);
 groups.sort((a,b)=>a.group_name<b.group_name?-1:a.group_name>b.group_name?1:0);
 creation_receipts.sort((a,b)=>a.group_name<b.group_name?-1:a.group_name>b.group_name?1:0);
 const inventory={boot_id:p.boot_id,delegated_parent:p.delegated_parent,parent_identity:p.parent_identity,lifecycle_lock_present:!!lifecycleLock,journal_lock_present:!!journalLock,groups,creation_receipts};
 assert.ok(Buffer.byteLength(JSON.stringify(inventory))<=MAX_BYTES,'Inventory byte budget');
 return {inventory,journalLock,lifecycleLock};
}
function acquire({directory:dest,history,challenge}){
 assert.ok(hex(challenge),'Independent observation challenge required');
 R.verifyHistory(history);assert.ok(!history.records.some(r=>r.payload.event.challenge===challenge),'Observation challenge overlaps journal');
 const dir=directory(dest),start=process.hrtime.bigint(),a=sample(dir,history),b=sample(dir,history);
 assert.deepEqual(a,b,'Repeated observation mismatch');
 const elapsed_ms=Number((process.hrtime.bigint()-start+999999n)/1000000n);
 assert.ok(elapsed_ms<=MAX_WINDOW_MS,'Observation window exceeded');
 return Object.freeze({schema:'palaco.citadel.kernel-observation/1',method:'READ_ONLY_DOUBLE_SAMPLE',journal_head_sha256:history.pins.head_sha256,challenge,elapsed_ms,inventory:a.inventory});
}
function payloadFor({history,observation,witnesses,trust}){
 exact(trust,['journal_head_sha256','challenge','witness_roster_sha256','excluded_roles','observation_sha256']);
 for(const k of ['journal_head_sha256','challenge','witness_roster_sha256','observation_sha256'])assert.ok(hex(trust[k]),'Independent observation anchor required');
 exact(observation,['schema','method','journal_head_sha256','challenge','elapsed_ms','inventory']);
 assert.equal(observation.schema,'palaco.citadel.kernel-observation/1');assert.equal(observation.method,'READ_ONLY_DOUBLE_SAMPLE','Observation method mismatch');
 assert.ok(Number.isSafeInteger(observation.elapsed_ms)&&observation.elapsed_ms>=0&&observation.elapsed_ms<=MAX_WINDOW_MS,'Observation window exceeded');
 assert.equal(observation.journal_head_sha256,trust.journal_head_sha256,'Observation head mismatch');assert.equal(observation.challenge,trust.challenge,'Observation challenge mismatch');
 assert.ok(Buffer.byteLength(JSON.stringify(observation))<=MAX_BYTES,'Observation byte budget');
 assert.equal(observationDigest(observation),trust.observation_sha256,'Independent observation mismatch');
 // Reuse the full custody schema, replay, role separation and classification checks.
 const cp=C.payloadFor({history,inventory:observation.inventory,witnesses,trust:{journal_head_sha256:trust.journal_head_sha256,inventory_sha256:C.inventoryDigest(observation.inventory),witness_roster_sha256:trust.witness_roster_sha256,challenge:trust.challenge,excluded_roles:trust.excluded_roles}});
 return {schema:'palaco.citadel.kernel-observation-attestation/1',observation_sha256:trust.observation_sha256,journal_head_sha256:cp.journal_head_sha256,inventory_sha256:cp.inventory_sha256,
 entries_sha256:cp.entries_sha256,witness_roster_sha256:cp.witness_roster_sha256,excluded_roles_sha256:cp.excluded_roles_sha256,challenge:trust.challenge,elapsed_ms:observation.elapsed_ms,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'observation\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function verifyObservation(input){
 const p=payloadFor(input),r=input.receipt;exact(r,['payload','signatures']);assert.deepEqual(r.payload,p,'Observation payload mismatch');
 assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two observation signatures required');
 for(let i=0;i<2;i++){
  const w=input.witnesses[i],s=r.signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Wrong observation signer');assert.equal(s.spki_sha256,w.spki_sha256,'Observation key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid observation signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Observation signature rejected');
 }
 const d=receiptDigest(r);assert.ok(hex(input.external_receipt_sha256)&&d===input.external_receipt_sha256,'Independent observation receipt mismatch');
 assert.ok(Array.isArray(input.external_observations)&&input.external_observations.length<=128,'Observation budget');for(const o of input.external_observations)assert.deepEqual(o,r,'Conflicting observation receipt');
 return Object.freeze({schema:'palaco.citadel.verified-kernel-observation/1',receipt_sha256:d,observation_sha256:p.observation_sha256,journal_head_sha256:p.journal_head_sha256,inventory_sha256:p.inventory_sha256,entries_sha256:p.entries_sha256,
 observation_signatures_verified:2,observation_window_bound_verified:true,journal_binding_verified:true,reported_double_sample_bound:true,live_kernel_origin_verified:false,atomic_inventory_verified:false,challenge_freshness_verified:false,owner_liveness_verified:false,external_anchor_persistence_verified:false,
 cleanup_authorized:false,lock_clearance_approved:false,worker_execution_authorized:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_SCAN,MAX_BYTES,MAX_WINDOW_MS,acquire,observationDigest,payloadFor,messageFor,receiptDigest,verifyObservation});
