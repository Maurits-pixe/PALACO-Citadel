'use strict';
// v7.148: single-host private POSIX store with cooperating writers.
// External current archive, succession and governance anchors remain mandatory.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {TextDecoder}=require('node:util');
const {GENESIS_SHA256,MAX_REVOCATIONS,verifyRevokedCustodySuccession}=
 require('./github-proof-v7147-custody-witness-revocation.cjs');
const FILE='custody-revocations-v7148.json',LOCK='custody-revocations-v7148.lock';
const SCHEMA='palaco.citadel.atelier.stored-custody-revocations/1';
const MAX_BYTES=256*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain revocation storage record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected revocation storage fields');
}
function snapshotText({archive_sha256,governance_pins,revocations}){
 assert.ok(isSha(archive_sha256),'Independent archive SHA required');
 assert.ok(Array.isArray(governance_pins)&&governance_pins.length===2&&governance_pins.every(isSha)&&new Set(governance_pins).size===2,'Two independent governance pins required');
 assert.ok(Array.isArray(revocations)&&revocations.length<=MAX_REVOCATIONS,'Bounded revocation history required');
 return JSON.stringify({schema:SCHEMA,archive_sha256,governance_pins:[...governance_pins].sort(),revocations});
}
function directoryFor(directory){
 assert.equal(typeof directory,'string','Existing private directory required');
 assert.ok(fs.constants.O_NOFOLLOW,'Storage requires O_NOFOLLOW');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid revocation storage directory');
 return dir;
}
function stat(file){try{return fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function regular(s){assert.ok(s&&s.isFile()&&!s.isSymbolicLink()&&s.nlink===1,'Invalid revocation storage file');}
function syncDir(dir){
 const fd=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function readExact(file){
 regular(stat(file));
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const a=fs.fstatSync(fd,{bigint:true});
  assert.ok(a.isFile()&&a.nlink===1n&&a.size>0n&&a.size<=BigInt(MAX_BYTES),'Invalid or oversized revocation snapshot');
  const bytes=Buffer.alloc(Number(a.size));let offset=0;
  while(offset<bytes.length){const n=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);assert.ok(n>0,'Truncated revocation snapshot');offset+=n;}
  const b=fs.fstatSync(fd,{bigint:true});
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs'])assert.equal(b[k],a[k],'Revocation snapshot changed during read');
  return bytes;
 }finally{fs.closeSync(fd);}
}
function decode(raw,expected,context){
 assert.ok(isSha(expected),'Independent exact revocation snapshot SHA required');
 assert.ok(raw.length>0&&raw.length<=MAX_BYTES,'Revocation snapshot byte budget exceeded');
 assert.equal(sha(raw),expected,'Revocation snapshot differs from independent SHA');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),value=JSON.parse(text);
 fields(value,['schema','archive_sha256','governance_pins','revocations']);
 assert.equal(value.schema,SCHEMA,'Invalid revocation storage schema');
 assert.equal(snapshotText(value),text,'Non-exact revocation snapshot encoding');
 assert.equal(value.archive_sha256,context.trust.expected_archive_sha256,'Revocation snapshot archive identity mismatch');
 assert.deepEqual(value.governance_pins,[...context.external_governance_pins].sort(),'Revocation snapshot governance identity mismatch');
 return value;
}
function verify(value,context,revocation_pins){
 const verified=verifyRevokedCustodySuccession({...context,revocations:value.revocations,revocation_pins});
 assert.equal(verified.archive_sha256,value.archive_sha256);
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.equal(verified.lock_clearance_approved,false);
 return verified;
}
function recover({directory,context,revocation_pins,expected_snapshot_sha256}){
 const dir=directoryFor(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 const before=stat(lock);if(before)regular(before);
 assert.ok(stat(file),'Missing committed revocation snapshot');
 const value=decode(readExact(file),expected_snapshot_sha256,context);
 const verified=verify(value,context,revocation_pins);
 const after=stat(lock);if(after)regular(after);
 return Object.freeze({value,verified,snapshot_sha256:expected_snapshot_sha256,
  lock_present:!!(before||after),authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
function commit({directory,context,revocations,revocation_pins,expected_snapshot_sha256,
 previous_revocation_pins,previous_snapshot_sha256}){
 const dir=directoryFor(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 const raw=Buffer.from(snapshotText({archive_sha256:context.trust.expected_archive_sha256,
  governance_pins:context.external_governance_pins,revocations}),'utf8');
 const next=decode(raw,expected_snapshot_sha256,context),verified=verify(next,context,revocation_pins);
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 let success=false;
 try{
  fs.writeFileSync(fdLock,'PALACO v7.148 DRAFT / HOLD / DENY\n');fs.fsyncSync(fdLock);syncDir(dir);
  const old=stat(file);
  if(old){
   regular(old);
   assert.ok(previous_revocation_pins&&isSha(previous_snapshot_sha256),'Independent predecessor revocation anchors required');
   const prior=recover({directory:dir,context,revocation_pins:previous_revocation_pins,expected_snapshot_sha256:previous_snapshot_sha256});
   assert.equal(next.revocations.length,prior.value.revocations.length+1,'Exactly one revocation append required');
   for(let i=0;i<prior.value.revocations.length;i++)
    assert.equal(JSON.stringify(next.revocations[i]),JSON.stringify(prior.value.revocations[i]),'Historical revocation prefix altered');
   assert.ok(revocation_pins.floor_sequence>=previous_revocation_pins.floor_sequence,'Revocation rollback floor regression');
   if(revocation_pins.floor_sequence===previous_revocation_pins.floor_sequence)
    assert.equal(revocation_pins.floor_sha256,previous_revocation_pins.floor_sha256,'Historical revocation floor altered');
   assert.notEqual(revocation_pins.head_sha256,previous_revocation_pins.head_sha256,'Fresh revocation head required');
  }else{
   assert.equal(previous_revocation_pins,undefined,'Missing committed revocation predecessor');
   assert.equal(previous_snapshot_sha256,undefined,'Missing committed revocation predecessor');
   assert.equal(next.revocations.length,0,'Initialize with independently pinned empty revocation genesis');
   assert.equal(revocation_pins.head_sha256,GENESIS_SHA256,'Invalid initial revocation head');
   assert.equal(revocation_pins.floor_sequence,0,'Invalid initial revocation floor');
  }
  const temp=path.join(dir,'.revocations-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);syncDir(dir);success=true;
 }finally{
  // Fail closed after lock acquisition; never promote orphan temp files.
  fs.closeSync(fdLock);if(success){fs.unlinkSync(lock);syncDir(dir);}
 }
 return Object.freeze({snapshot_sha256:expected_snapshot_sha256,revocation_head_sha256:verified.revocation_head_sha256,
  revocation_count:verified.revocation_count,next_handoff_blocked:verified.next_handoff_blocked,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={FILE,LOCK,SCHEMA,MAX_BYTES,snapshotText,recover,commit};
