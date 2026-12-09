'use strict';
// Private single-host POSIX directory and cooperating writers only.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {MAX_ENTRIES,verifyHistory}=require('./github-governance-checkpoints-v7173.cjs');
const FILE='constitutional-checkpoints-v7174.json',LOCK='constitutional-checkpoints-v7174.lock',SCHEMA='palaco.citadel.constitutional-checkpoint-storage/1';
const MAX_BYTES=16*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain storage record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected storage fields');}
function snapshotText(entries){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded nonempty checkpoint history required');
 return JSON.stringify({schema:SCHEMA,entries});
}
function directoryFor(directory){
 assert.equal(typeof directory,'string','Existing private directory required');
 assert.ok(fs.constants.O_NOFOLLOW,'Storage requires O_NOFOLLOW');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid checkpoint storage directory');
 return dir;
}
function stat(file){try{return fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function regular(s){assert.ok(s&&s.isFile()&&!s.isSymbolicLink()&&s.nlink===1,'Invalid checkpoint storage file');}
function syncDir(dir){
 const fd=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function readExact(file){
 regular(stat(file));
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const a=fs.fstatSync(fd,{bigint:true});
  assert.ok(a.isFile()&&a.nlink===1n&&a.size>0n&&a.size<=BigInt(MAX_BYTES),'Invalid or oversized checkpoint snapshot');
  const bytes=Buffer.alloc(Number(a.size));let offset=0;
  while(offset<bytes.length){const n=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);assert.ok(n>0,'Truncated checkpoint snapshot');offset+=n;}
  const b=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(file,{bigint:true});
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){assert.equal(b[k],a[k],'Checkpoint snapshot changed during read');assert.equal(last[k],a[k],'Checkpoint path changed during read');}
  return bytes;
 }finally{fs.closeSync(fd);}
}

function decode(raw,expected){
 assert.ok(isSha(expected),'Independent snapshot digest required');
 assert.ok(raw.length>0&&raw.length<=MAX_BYTES,'Snapshot byte budget');
 assert.equal(sha(raw),expected,'Snapshot differs from external digest');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),value=JSON.parse(text);
 exact(value,['schema','entries']);assert.equal(value.schema,SCHEMA);
 assert.equal(snapshotText(value.entries),text,'Non-exact snapshot encoding');return value.entries;
}
function verify(entries,context,pins){
 exact(context,['base','checkpoints','externalIncidents','externalObservations']);
 const result=verifyHistory({...context,entries,pins});
 assert.equal(result.authorization,'DENY');assert.equal(result.release_approved,false);
 return result;
}
function recover({directory,context,pins,expected_snapshot_sha256}){
 const dir=directoryFor(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 const before=stat(lock);if(before)regular(before);
 assert.ok(stat(file),'Missing committed snapshot');
 const entries=decode(readExact(file),expected_snapshot_sha256),verified=verify(entries,context,pins);
 const after=stat(lock);if(after)regular(after);
 return Object.freeze({entries,verified,snapshot_sha256:expected_snapshot_sha256,lock_present:!!(before||after),
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
function priorContext(context,prior){
 const ids=new Set(prior.filter(e=>e.event.payload.kind==='RUNTIME_EMERGENCY').map(e=>e.event.payload.transition.incident.id));
 return {...context,externalIncidents:context.externalIncidents.filter(i=>ids.has(i.id)),
  externalObservations:context.externalObservations.filter(o=>o.position<=prior.length)};
}
function commit({directory,context,entries,pins,expected_snapshot_sha256,previous_pins,previous_snapshot_sha256}){
 const dir=directoryFor(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 const raw=Buffer.from(snapshotText(entries),'utf8'),next=decode(raw,expected_snapshot_sha256),verified=verify(next,context,pins);
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 let success=false;
 try{
  fs.writeFileSync(fdLock,'PALACO v7.174 DRAFT / HOLD / DENY\n');fs.fsyncSync(fdLock);syncDir(dir);
  const old=stat(file);
  if(old){
   regular(old);assert.ok(previous_pins&&isSha(previous_snapshot_sha256),'Independent predecessor anchors required');
   const prior=decode(readExact(file),previous_snapshot_sha256);
   assert.equal(next.length,prior.length+1,'Exactly one checkpoint append required');
   assert.equal(pins.genesis_sha256,previous_pins.genesis_sha256,'Genesis anchor changed');
   assert.equal(pins.checkpoint_sha256,previous_pins.checkpoint_sha256,'Checkpoint anchor changed');
   verify(prior,priorContext(context,prior),previous_pins);
   for(let i=0;i<prior.length;i++)assert.equal(JSON.stringify(next[i]),JSON.stringify(prior[i]),'Historical prefix altered');
   assert.ok(pins.floor_position>=previous_pins.floor_position,'Rollback floor regression');
   if(pins.floor_position===previous_pins.floor_position)assert.equal(pins.floor_sha256,previous_pins.floor_sha256,'Historical floor altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,'Fresh checkpoint head required');
  }else{
   assert.equal(previous_pins,undefined,'Missing committed predecessor');assert.equal(previous_snapshot_sha256,undefined,'Missing committed predecessor');
   assert.equal(next.length,1,'Initial snapshot must contain exactly one entry');
   assert.equal(pins.floor_position,1,'Initial checkpoint floor required');
  }
  const temp=path.join(dir,'.constitutional-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);syncDir(dir);success=true;
 }finally{fs.closeSync(fdLock);if(success){fs.unlinkSync(lock);syncDir(dir);}}
 return Object.freeze({snapshot_sha256:expected_snapshot_sha256,checkpoint_head_sha256:verified.head_sha256,checkpoint_count:verified.position,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={FILE,LOCK,SCHEMA,MAX_BYTES,snapshotText,recover,commit};
