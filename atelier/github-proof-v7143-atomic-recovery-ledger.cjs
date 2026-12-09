'use strict';
// v7.143 — single-host, cooperating writers in a private local directory.
// Read-only recovery never removes a lock or promotes a temporary snapshot.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {TextDecoder}=require('node:util');
const {GENESIS_SHA256,MAX_ENTRIES,verifyHistoricalRecoveryLedger}=
 require('./github-proof-v7142-historical-crash-recovery-ledger.cjs');
const FILE='historical-crash-recovery-ledger-v7143.json';
const LOCK='historical-crash-recovery-ledger-v7143.lock';
const SCHEMA='palaco.citadel.atelier.stored-historical-crash-recovery-ledger/1';
const MAX_BYTES=192*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function checkDir(directory){
 assert.equal(typeof directory,'string','Existing private storage directory required');
 assert.ok(fs.constants.O_NOFOLLOW,'Storage requires O_NOFOLLOW support');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid recovery storage directory');
 return dir;
}
function statIfPresent(file){
 try{return fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return null;throw e;}
}
function regular(st){assert.ok(st&&st.isFile()&&!st.isSymbolicLink()&&st.nlink===1,'Invalid recovery storage file');}
function syncDir(dir){
 const fd=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function snapshotText(entries){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded recovery entries required');
 return JSON.stringify({schema:SCHEMA,entries});
}
function decode(raw,expected){
 assert.ok(isSha(expected),'Independent exact snapshot SHA required');
 assert.ok(raw.length>0&&raw.length<=MAX_BYTES,'Recovery storage byte budget exceeded');
 assert.equal(sha(raw),expected,'Recovery snapshot differs from independent SHA');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
 const data=JSON.parse(text);
 assert.ok(data&&Object.getPrototypeOf(data)===Object.prototype,'Plain stored recovery snapshot required');
 assert.deepEqual(Object.keys(data).sort(),['entries','schema'],'Unexpected recovery snapshot fields');
 assert.equal(data.schema,SCHEMA,'Invalid recovery storage schema');
 assert.equal(snapshotText(data.entries),text,'Non-exact recovery snapshot encoding');
 return data.entries;
}
function readExact(file){
 regular(statIfPresent(file));
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const before=fs.fstatSync(fd,{bigint:true});
  assert.ok(before.isFile()&&before.nlink===1n,'Invalid recovery storage file');
  assert.ok(before.size>0n&&before.size<=BigInt(MAX_BYTES),'Recovery storage byte budget exceeded');
  const bytes=Buffer.alloc(Number(before.size));let offset=0;
  while(offset<bytes.length){
   const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
   assert.ok(count>0,'Truncated recovery snapshot');offset+=count;
  }
  const after=fs.fstatSync(fd,{bigint:true});
  for(const field of ['dev','ino','size','mtimeNs','ctimeNs'])
   assert.equal(after[field],before[field],'Recovery snapshot changed during read');
  return bytes;
 }finally{fs.closeSync(fd);}
}
function verify(entries,pins,trust){
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,'Independent recovery trust required');
 const verified=verifyHistoricalRecoveryLedger({entries,pins,
  external_recovery_anchors:trust.external_recovery_anchors,
  external_observations:trust.external_observations});
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.equal(verified.lock_clearance_approved,false);
 return verified;
}
function recover({directory,pins,trust,expected_snapshot_sha256}){
 const dir=checkDir(directory),lock=path.join(dir,LOCK),file=path.join(dir,FILE);
 const lockBefore=statIfPresent(lock);
 if(lockBefore)regular(lockBefore);
 assert.ok(statIfPresent(file),'Missing committed recovery snapshot');
 const entries=decode(readExact(file),expected_snapshot_sha256);
 const verified=verify(entries,pins,trust);
 const lockAfter=statIfPresent(lock);
 if(lockAfter)regular(lockAfter);
 return Object.freeze({entries,verified,snapshot_sha256:expected_snapshot_sha256,
  lock_present:!!(lockBefore||lockAfter),authorization:'DENY',release_approved:false,lock_clearance_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
function commit({directory,entries,pins,trust,expected_snapshot_sha256,
 previous_pins,previous_snapshot_sha256}){
 const dir=checkDir(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256,'Independent recovery genesis required');
 const raw=Buffer.from(snapshotText(entries),'utf8');
 // Verify the exact serialized value that will be written, not the live input.
 const next=decode(raw,expected_snapshot_sha256);
 const verified=verify(next,pins,trust);
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 let temp=null,success=false;
 try{
  fs.writeFileSync(fdLock,'PALACO v7.143 DRAFT / HOLD / DENY\n');
  fs.fsyncSync(fdLock);syncDir(dir);
  const existing=statIfPresent(file);
  if(existing){
   regular(existing);
   assert.ok(previous_pins&&isSha(previous_snapshot_sha256),'Independent previous snapshot and ledger pins required');
   const prior=recover({directory:dir,pins:previous_pins,trust,expected_snapshot_sha256:previous_snapshot_sha256});
   assert.equal(next.length,prior.entries.length+1,'Exactly one recovery attestation append required');
   for(let i=0;i<prior.entries.length;i++)
    assert.equal(JSON.stringify(next[i]),JSON.stringify(prior.entries[i]),'Historical recovery prefix altered');
   assert.equal(pins.floor_sequence,previous_pins.floor_sequence,'Historical floor sequence changed');
   assert.equal(pins.floor_sha256,previous_pins.floor_sha256,'Historical floor SHA changed');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,'Fresh independent recovery head required');
  }else{
   assert.equal(previous_pins,undefined,'Missing committed predecessor snapshot');
   assert.equal(previous_snapshot_sha256,undefined,'Missing committed predecessor snapshot');
   assert.equal(next.length,1,'Initial recovery snapshot must contain exactly one entry');
   assert.equal(pins.floor_sequence,1,'Initial recovery rollback floor must be one');
  }
  temp=path.join(dir,'.recovery-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);temp=null;syncDir(dir);
  success=true;
 }finally{
  // Fail closed on any error after lock creation, even before publication.
  // Leave orphan temp files for external review; never promote them.
  fs.closeSync(fdLock);
  if(success){fs.unlinkSync(lock);syncDir(dir);}
 }
 return Object.freeze({head_sha256:verified.head_sha256,recovery_count:verified.recovery_count,
  snapshot_sha256:expected_snapshot_sha256,authorization:'DENY',release_approved:false,lock_clearance_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={FILE,LOCK,SCHEMA,MAX_BYTES,snapshotText,recover,commit};
