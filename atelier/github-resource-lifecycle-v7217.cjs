'use strict';
// Prospective review-only creation and binding; not a cross-filesystem transaction.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const R=require('./github-resource-recovery-v7216.cjs'),CG=require('./github-cgroup-controls-v7215.cjs');
const LOCK='lifecycle-v7217.lock',MAX_BYTES=16384;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const controls=Object.freeze({'memory.max':String(CG.LIMITS.memory_bytes),'memory.swap.max':'0','memory.oom.group':'1','pids.max':String(CG.LIMITS.pids),'cpu.max':'100000 100000'});
const nameOk=x=>typeof x==='string'&&/^palaco-v7215-[a-f0-9]{32}$/.test(x);
const ident=s=>({dev:String(s.dev),ino:String(s.ino)});
function same(a,b){assert.deepEqual(a,b,'Filesystem identity conflict');}
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain lifecycle record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected lifecycle fields');}
function transition(previous,trust,record,kind){
 R.verifyHistory(previous);R.verifyHistory(trust);
 assert.deepEqual(trust.policy,previous.policy,'Recovery policy changed');
 assert.deepEqual(trust.records,[...previous.records,record],'Exact single transition required');
 assert.equal(record.payload.event.kind,kind,'Wrong lifecycle event');
 assert.ok(nameOk(record.payload.event.group_name),'Invalid group name');
 assert.ok(trust.pins.floor_position>=previous.pins.floor_position,'Floor regression');
 for(const o of previous.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
 return record.payload.event;
}
function receiptDigest(r){return sha('PALACO-CITADEL-LIFECYCLE-V7217\0'+JSON.stringify(r));}
function creationReceipt(policy,intent,group_identity){
 assert.equal(intent.payload.event.kind,'INTENT','Intent required');
 return {schema:'palaco.citadel.resource-creation/1',journal_id:policy.journal_id,boot_id:policy.boot_id,delegated_parent:policy.delegated_parent,parent_identity:policy.parent_identity,
 group_name:intent.payload.event.group_name,group_identity,intent_sha256:R.recordDigest(intent),runtime_policy_sha256:policy.runtime_policy_sha256,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyBinding({previous_trust,trust,record,receipt,external_receipt_sha256}){
 const e=transition(previous_trust,trust,record,'BIND');
 assert.ok(hex(external_receipt_sha256)&&receiptDigest(receipt)===external_receipt_sha256,'Independent creation receipt mismatch');
 const intent=previous_trust.records.find(r=>r.payload.event.kind==='INTENT'&&r.payload.event.group_name===e.group_name);
 assert.ok(intent,'Missing historical intent');
 assert.deepEqual(receipt,creationReceipt(trust.policy,intent,e.group_identity),'Creation receipt binding mismatch');
 return Object.freeze({group_name:e.group_name,group_identity:Object.freeze({...e.group_identity}),receipt_sha256:external_receipt_sha256,authorization:'DENY',cleanup_authorized:false,worker_execution_authorized:false});
}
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
function parentFor(p){
 const parent=CG.checkParent(p.delegated_parent);
 assert.equal(readSmall('/proc/sys/kernel/random/boot_id',128),p.boot_id,'Linux boot identity mismatch');
 same(ident(fs.lstatSync(parent,{bigint:true})),p.parent_identity);
 return parent;
}
function groupIdentity(p,group){
 const s=fs.lstatSync(group,{bigint:true});assert.ok(s.isDirectory()&&!s.isSymbolicLink(),'Invalid group directory');
 assert.equal(fs.statfsSync(group).type,0x63677270,'cgroup v2 filesystem required');
 assert.ok(readSmall(path.join(group,'cgroup.events')).split('\n').includes('populated 0'),'Group not empty');
 assert.equal(readSmall(path.join(group,'cgroup.procs')),'','Group not empty');
 for(const [k,v] of Object.entries(controls))assert.equal(readSmall(path.join(group,k)),v,'Control readback mismatch');
 same(ident(s),ident(fs.lstatSync(group,{bigint:true})));parentFor(p);return ident(s);
}
function receiptPath(dir,group){assert.ok(nameOk(group),'Invalid group name');return path.join(dir,'lifecycle-'+group+'.json');}
function publish(dir,file,r){
 const raw=Buffer.from(JSON.stringify(r));assert.ok(raw.length<=MAX_BYTES,'Receipt byte budget');
 const temp=path.join(dir,'.lifecycle-'+crypto.randomBytes(16).toString('hex')+'.tmp'),fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged receipt changed');fs.linkSync(temp,file);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readExact(file,MAX_BYTES),raw,'Published receipt changed');
}
function locked(dir,fn){
 const file=path.join(dir,LOCK),fd=fs.openSync(file,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{fs.writeFileSync(fd,'PALACO v7.217 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);const r=fn();success=true;return r;}finally{fs.closeSync(fd);if(success){fs.unlinkSync(file);syncDir(dir);}}
}
function recoverJournal(dir,trust){
 const r=R.recover({directory:dir,trust});assert.equal(r.writer_lock_present,false,'Recovery journal locked');return r;
}
function createWithIntent({directory:dest,previous_trust,trust,record}){
 const e=transition(previous_trust,trust,record,'INTENT'),dir=directory(dest),p=trust.policy,parent=parentFor(p),group=path.join(parent,e.group_name),file=receiptPath(dir,e.group_name);
 return locked(dir,()=>{
  recoverJournal(dir,previous_trust);parentFor(p);
  assert.equal(stat(group),null,'Group already exists');assert.equal(stat(file),null,'Creation receipt already exists');
  R.append({directory:dir,previous_trust,trust,record});recoverJournal(dir,trust);
  parentFor(p);fs.mkdirSync(group,0o700);const initial=ident(fs.lstatSync(group,{bigint:true}));
  for(const [k,v] of Object.entries(controls)){same(initial,ident(fs.lstatSync(group,{bigint:true})));fs.writeFileSync(path.join(group,k),v);}
  const id=groupIdentity(p,group);same(initial,id);const receipt=creationReceipt(p,record,id);
  publish(dir,file,receipt);recoverJournal(dir,trust);
  return Object.freeze({receipt:Object.freeze(receipt),receipt_sha256:receiptDigest(receipt),status:'CREATED_PENDING_BIND',intent_published_before_mkdir:true,cleanup_authorized:false,worker_execution_authorized:false,authorization:'DENY',release_approved:false});
 });
}
function bindCreated({directory:dest,previous_trust,trust,record,external_receipt_sha256}){
 const e=transition(previous_trust,trust,record,'BIND'),dir=directory(dest),p=trust.policy,parent=parentFor(p);
 return locked(dir,()=>{
  recoverJournal(dir,previous_trust);
  const bytes=readExact(receiptPath(dir,e.group_name),MAX_BYTES),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),receipt=JSON.parse(text);
  assert.equal(JSON.stringify(receipt),text,'Non-exact creation receipt');
  const r=verifyBinding({previous_trust,trust,record,receipt,external_receipt_sha256});
  same(groupIdentity(p,path.join(parent,e.group_name)),r.group_identity);
  R.append({directory:dir,previous_trust,trust,record});recoverJournal(dir,trust);
  same(groupIdentity(p,path.join(parent,e.group_name)),r.group_identity);
  return Object.freeze({...r,status:'BOUND_REVIEW_ONLY',release_approved:false});
 });
}
function inspect({directory:dest,trust}){
 const dir=directory(dest),before=stat(path.join(dir,LOCK)),r=R.inspect({directory:dir,trust}),after=stat(path.join(dir,LOCK));
 return Object.freeze({...r,lifecycle_lock_present:!!(before||after),automatic_recovery_approved:false,worker_execution_authorized:false});
}
module.exports=Object.freeze({LOCK,receiptDigest,creationReceipt,verifyBinding,createWithIntent,bindCreated,inspect});
