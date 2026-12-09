'use strict';
// v7.152 — private single-host POSIX storage, cooperating writers only.
// Independent current and previous anchors must be obtained out of band.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {TextDecoder}=require('node:util');
const {MAX_ENTRIES,verifyHistoricalGovernanceCheckpoints}=
 require('./github-proof-v7151-historical-governance-checkpoint-ledger.cjs');
const FILE='historical-governance-checkpoints-v7152.json',LOCK='historical-governance-checkpoints-v7152.lock';
const SCHEMA='palaco.citadel.atelier.stored-governance-checkpoints/1';
const MAX_BYTES=64*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain checkpoint storage record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected checkpoint storage fields');
}
function snapshotText(entries){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded checkpoint storage history required');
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
  const b=fs.fstatSync(fd,{bigint:true});
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs'])assert.equal(b[k],a[k],'Checkpoint snapshot changed during read');
  return bytes;
 }finally{fs.closeSync(fd);}
}
function decode(raw,expected){
 assert.ok(isSha(expected),'Independent exact checkpoint snapshot SHA required');
 assert.ok(raw.length>0&&raw.length<=MAX_BYTES,'Checkpoint snapshot byte budget exceeded');
 assert.equal(sha(raw),expected,'Checkpoint snapshot differs from independent SHA');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),value=JSON.parse(text);
 fields(value,['schema','entries']);assert.equal(value.schema,SCHEMA,'Invalid checkpoint storage schema');
 assert.equal(snapshotText(value.entries),text,'Non-exact checkpoint snapshot encoding');
 return value.entries;
}
function verify(entries,context,pins){
 fields(context,['external_checkpoint_anchors','external_governance_pins','external_observations']);
 const r=verifyHistoricalGovernanceCheckpoints({entries,pins,...context});
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
 return r;
}
function recover({directory,context,pins,expected_snapshot_sha256}){
 const dir=directoryFor(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 const before=stat(lock);if(before)regular(before);
 assert.ok(stat(file),'Missing committed checkpoint snapshot');
 const entries=decode(readExact(file),expected_snapshot_sha256),verified=verify(entries,context,pins);
 const after=stat(lock);if(after)regular(after);
 return Object.freeze({entries,verified,snapshot_sha256:expected_snapshot_sha256,
  lock_present:!!(before||after),authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
function commit({directory,context,entries,pins,expected_snapshot_sha256,previous_pins,previous_snapshot_sha256}){
 const dir=directoryFor(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 const raw=Buffer.from(snapshotText(entries),'utf8'),next=decode(raw,expected_snapshot_sha256);
 const verified=verify(next,context,pins);
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 let success=false;
 try{
  fs.writeFileSync(fdLock,'PALACO v7.152 DRAFT / HOLD / DENY\n');fs.fsyncSync(fdLock);syncDir(dir);
  const old=stat(file);
  if(old){
   regular(old);
   assert.ok(previous_pins&&isSha(previous_snapshot_sha256),'Independent predecessor checkpoint anchors required');
   const prior=decode(readExact(file),previous_snapshot_sha256);
   assert.equal(next.length,prior.length+1,'Exactly one checkpoint append required');
   // The current full verification above already checked all external observations.
   // Replay the old snapshot against its independent old head, with observations
   // applicable to that prefix only; a newer observation cannot veto old-prefix replay.
   const priorContext={...context,external_observations:context.external_observations.filter(o=>o.sequence<=prior.length)};
   verify(prior,priorContext,previous_pins);
   for(let i=0;i<prior.length;i++)assert.equal(JSON.stringify(next[i]),JSON.stringify(prior[i]),'Historical checkpoint prefix altered');
   assert.ok(pins.floor_sequence>=previous_pins.floor_sequence,'Checkpoint rollback floor regression');
   if(pins.floor_sequence===previous_pins.floor_sequence)
    assert.equal(pins.floor_sha256,previous_pins.floor_sha256,'Historical checkpoint floor altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,'Fresh checkpoint head required');
  }else{
   assert.equal(previous_pins,undefined,'Missing committed checkpoint predecessor');
   assert.equal(previous_snapshot_sha256,undefined,'Missing committed checkpoint predecessor');
   assert.equal(next.length,1,'Initial checkpoint snapshot must contain exactly one entry');
   assert.equal(pins.floor_sequence,1,'Invalid initial checkpoint floor');
  }
  const temp=path.join(dir,'.checkpoints-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);syncDir(dir);success=true;
 }finally{
  // Fail closed after lock acquisition; no orphan promotion or lock recovery.
  fs.closeSync(fdLock);if(success){fs.unlinkSync(lock);syncDir(dir);}
 }
 return Object.freeze({snapshot_sha256:expected_snapshot_sha256,checkpoint_head_sha256:verified.head_sha256,
  checkpoint_count:verified.checkpoint_count,next_handoff_blocked:verified.next_handoff_blocked,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={FILE,LOCK,SCHEMA,MAX_BYTES,snapshotText,recover,commit};
