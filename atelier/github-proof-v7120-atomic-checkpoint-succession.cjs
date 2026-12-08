'use strict';
// v7.120 — bounded atomic local snapshots for independently verified historical
// checkpoint succession. Does NOT publish anchors, repair locks or grant release.
// Historical v7.118 custody source snapshots must remain independently present.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_SHA256,verifyCheckpointSuccessionHistory}=require('./github-proof-v7119-checkpoint-succession-ledger.cjs');
const FILE='checkpoint-succession-v7120.json';
const LOCK='checkpoint-succession-v7120.lock';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function checkDir(directory){
 assert.equal(typeof directory,'string','Existing checkpoint succession directory required');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid checkpoint succession directory');
 return dir;
}
function readExact(file){
 const flags=fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0);
 let fd;
 try{
  fd=fs.openSync(file,flags);
  const st=fs.fstatSync(fd);
  assert.ok(st.isFile()&&st.size>0&&st.size<=MAX_BYTES,'Invalid or unbounded checkpoint history snapshot');
  const bytes=Buffer.alloc(st.size);let read=0;
  while(read<bytes.length){
   const n=fs.readSync(fd,bytes,read,bytes.length-read,read);
   assert.ok(n>0,'Truncated historical checkpoint snapshot');read+=n;
  }
  return bytes.toString('utf8');
 }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function snapshotText(entries){
 // Preserve original JSON order: v7.105 binds JSON.stringify(handoff) as a hash.
 return JSON.stringify({schema:'palaco.citadel.atelier.stored-checkpoint-succession/1',entries});
}
function readSnapshot(file){
 const raw=readExact(file),parsed=JSON.parse(raw);
 assert.ok(parsed&&Object.getPrototypeOf(parsed)===Object.prototype,
  'Plain checkpoint succession snapshot required');
 assert.deepEqual(Object.keys(parsed).sort(),['entries','schema'],'Unexpected checkpoint snapshot fields');
 assert.equal(parsed.schema,'palaco.citadel.atelier.stored-checkpoint-succession/1',
  'Wrong checkpoint succession schema');
 assert.ok(Array.isArray(parsed.entries),'Missing stored checkpoint transitions');
 assert.equal(raw,snapshotText(parsed.entries),'Noncanonical checkpoint succession snapshot encoding');
 return {entries:parsed.entries,snapshot_sha256:sha(raw)};
}
function recover({directory,pins,external_checkpoint_pins,
 independent_checkpoint_observer_rosters,external_checkpoint_observations,
 expected_snapshot_sha256}){
 const dir=checkDir(directory),file=path.join(dir,FILE);
 assert.ok(fs.existsSync(file),'Missing committed checkpoint succession snapshot');
 const snapshot=readSnapshot(file);
 if(expected_snapshot_sha256!==undefined){
  assert.match(expected_snapshot_sha256,/^[a-f0-9]{64}$/,'Invalid independent checkpoint snapshot pin');
  assert.equal(snapshot.snapshot_sha256,expected_snapshot_sha256,
   'Checkpoint succession snapshot pin mismatch');
 }
 const verified=verifyCheckpointSuccessionHistory({entries:snapshot.entries,pins,
  external_checkpoint_pins,independent_checkpoint_observer_rosters,external_checkpoint_observations});
 return Object.freeze({...snapshot,verified});
}
function commit({directory,entries,pins,previous_pins,external_checkpoint_pins,
 independent_checkpoint_observer_rosters,external_checkpoint_observations}){
 const dir=checkDir(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded checkpoint succession history required');
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256,'Independent checkpoint succession genesis required');
 const lockFd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
 let temp=null;
 try{
  fs.writeSync(lockFd,Buffer.from('PALACO v7.120 DRAFT / HOLD / DENY\n'));
  fs.fsyncSync(lockFd);
  if(fs.existsSync(file)){
   assert.ok(previous_pins,'Previous independently pinned succession head required');
   const prior=recover({directory:dir,pins:previous_pins,external_checkpoint_pins,
    independent_checkpoint_observer_rosters,external_checkpoint_observations});
   assert.equal(entries.length,prior.entries.length+1,'Exactly one checkpoint succession append required');
   for(let i=0;i<prior.entries.length;i++)
    assert.equal(canonical(entries[i]),canonical(prior.entries[i]),
     'Historical checkpoint succession prefix altered');
   assert.equal(pins.floor_sequence,previous_pins.floor_sequence,
    'Historical checkpoint succession floor sequence altered');
   assert.equal(pins.floor_sha256,previous_pins.floor_sha256,
    'Historical checkpoint succession floor pin altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,
    'New independently pinned checkpoint succession head required');
  }else{
   assert.equal(entries.length,1,'Initial checkpoint succession snapshot must contain one entry');
   assert.equal(entries[0].previous_sha256,GENESIS_SHA256,
    'Initial checkpoint succession record must follow genesis');
   assert.equal(pins.floor_sequence,1,'Initial checkpoint succession floor must be one');
  }
  const verified=verifyCheckpointSuccessionHistory({entries,pins,external_checkpoint_pins,
   independent_checkpoint_observer_rosters,external_checkpoint_observations});
  const raw=snapshotText(entries);
  assert.ok(Buffer.byteLength(raw)<=MAX_BYTES,'Checkpoint succession snapshot exceeds storage bound');
  temp=path.join(dir,'.checkpoint-succession-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
  try{fs.writeFileSync(fd,raw,{encoding:'utf8'});fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);temp=null;
  const dirFd=fs.openSync(dir,fs.constants.O_RDONLY);
  try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
  return Object.freeze({head_sha256:verified.head_sha256,transition_count:verified.transition_count,
   snapshot_sha256:sha(raw),authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
 }finally{
  if(temp!==null){try{fs.unlinkSync(temp);}catch{}}
  fs.closeSync(lockFd);
  // Crash leaves an exclusive lock; manual independently authenticated recovery required.
  fs.unlinkSync(lock);
 }
}
module.exports={FILE,LOCK,MAX_BYTES,snapshotText,recover,commit};
