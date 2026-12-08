'use strict';
// v7.110 — single-host, fail-closed atomic local snapshot writer and recovery verifier.
// Preserve signed legacy handoff object ordering because v7.105 binds JSON.stringify(body).
// Entry ledger SHA-256 remains independently canonicalized by v7.109.
// The independently authenticated latest/floor anchors MUST come from outside this directory.
// This module neither publishes pins nor proves off-host durability/independence.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const assert=require('node:assert/strict');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyLedger,GENESIS_SHA256}=require('./github-proof-v7109-review-receipt-ledger.cjs');
const FILE='review-receipts-v7110.json';
const LOCK='review-receipts-v7110.lock';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function directoryCheck(directory){
 assert.equal(typeof directory,'string','Directory path required');
 const dir=path.resolve(directory);
 const stat=fs.lstatSync(dir);
 assert.ok(stat.isDirectory()&&!stat.isSymbolicLink(),'Directory must be real and pre-existing');
 return dir;
}
function noSymlinkRead(filename){
 const flag=fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW||0);
 let fd;
 try{
  fd=fs.openSync(filename,flag);
  const stat=fs.fstatSync(fd);
  assert.ok(stat.isFile()&&stat.size>0&&stat.size<=MAX_BYTES,'Invalid or unbounded ledger snapshot');
  const data=Buffer.alloc(stat.size);
  let read=0;
  while(read<stat.size){const n=fs.readSync(fd,data,read,stat.size-read,read);assert.ok(n>0,'Truncated snapshot');read+=n;}
  return data.toString('utf8');
 }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function parseSnapshot(raw){
 const value=JSON.parse(raw);
 assert.ok(value&&Object.getPrototypeOf(value)===Object.prototype,'Plain ledger snapshot required');
 assert.deepEqual(Object.keys(value).sort(),['entries','schema'],'Unexpected snapshot fields');
 assert.equal(value.schema,'palaco.citadel.atelier.durable-review-receipts/1','Wrong snapshot schema');
 assert.ok(Array.isArray(value.entries),'Missing stored receipt entries');
 assert.equal(JSON.stringify(value),raw,'Noncanonical stored snapshot bytes');
 return value.entries;
}
function inspect({directory,anchors,trust}){
 const dir=directoryCheck(directory),filename=path.join(dir,FILE);
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,'Independent trust input required');
 assert.ok(fs.existsSync(filename),'Missing committed snapshot (no implicit empty recovery)');
 const entries=parseSnapshot(noSymlinkRead(filename));
 const verified=verifyLedger({entries,anchors,...trust});
 return Object.freeze({entries,verified,snapshot_sha256:sha(JSON.stringify({schema:'palaco.citadel.atelier.durable-review-receipts/1',entries}))});
}
function commit({directory,entries,anchors,trust,previous_anchors}){
 const dir=directoryCheck(directory);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=128,'Bounded ledger candidate required');
 assert.ok(anchors&&anchors.genesis_sha256===GENESIS_SHA256,'Independent genesis anchor required');
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,'Independent trust required');
 const filename=path.join(dir,FILE),lock=path.join(dir,LOCK);
 // No stale-lock stealing. A crash requires human-controlled inspection and lock removal.
 const lockFd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
 let temp=null;
 try{
  fs.writeSync(lockFd,Buffer.from('PALACO v7.110 HOLD / DENY\n'));
  fs.fsyncSync(lockFd);
  const exists=fs.existsSync(filename);
  if(exists){
   assert.ok(previous_anchors,'Independent previously published anchors required');
   const old=inspect({directory:dir,anchors:previous_anchors,trust});
   assert.equal(entries.length,old.entries.length+1,'Exactly one append required');
   for(let i=0;i<old.entries.length;i++){
    assert.equal(canonical(entries[i]),canonical(old.entries[i]),'Historical snapshot prefix changed');
   }
   assert.equal(anchors.floor_sequence,previous_anchors.floor_sequence,'Historical rollback floor may not change here');
   assert.equal(anchors.floor_sha256,previous_anchors.floor_sha256,'Historical floor pin substitution');
   assert.notEqual(anchors.head_sha256,previous_anchors.head_sha256,'New independent head pin required');
  }else{
   assert.equal(entries.length,1,'First durable snapshot must contain exactly one entry');
   assert.equal(entries[0].previous_sha256,GENESIS_SHA256,'First snapshot must follow genesis');
   assert.equal(anchors.floor_sequence,1,'Initial floor sequence must be one');
  }
  const verified=verifyLedger({entries,anchors,...trust});
  const raw=JSON.stringify({schema:'palaco.citadel.atelier.durable-review-receipts/1',entries});
  assert.ok(Buffer.byteLength(raw)<=MAX_BYTES,'Snapshot exceeds storage bound');
  temp=path.join(dir,'.review-receipts-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
  try{fs.writeFileSync(fd,raw,{encoding:'utf8'});fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,filename);temp=null;
  // POSIX directory sync for rename persistence; fail closed on unsupported sync.
  const dirFd=fs.openSync(dir,fs.constants.O_RDONLY);
  try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
  return Object.freeze({head_sha256:verified.head_sha256,last_sequence:verified.last_sequence,
   snapshot_sha256:sha(raw),authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
 }finally{
  if(temp!==null){try{fs.unlinkSync(temp);}catch{}}
  fs.closeSync(lockFd);
  // Remove lock only after a fully returned or failed synchronous transaction;
  // any crash leaves the lock in place for explicit human recovery.
  fs.unlinkSync(lock);
 }
}
module.exports={FILE,LOCK,MAX_BYTES,inspect,commit};
