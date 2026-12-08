'use strict';
// v7.113 — bounded atomic local snapshots of v7.112 recovery-decision history.
// Independent anchors must be obtained out-of-band. No external pin publication,
// real independent custody, or multi-host crash durability is established.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_SHA256,verifyRecoveryHistory}=require('./github-proof-v7112-recovery-decision-ledger.cjs');
const FILE='recovery-history-v7113.json';
const LOCK='recovery-history-v7113.lock';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function checkDir(directory){
 assert.equal(typeof directory,'string','Existing recovery-history directory required');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid recovery-history directory');
 return dir;
}
function readExact(file){
 const flags=fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0);
 let fd;
 try{
  fd=fs.openSync(file,flags);
  const st=fs.fstatSync(fd);
  assert.ok(st.isFile()&&st.size>0&&st.size<=MAX_BYTES,'Invalid or oversized recovery snapshot');
  const bytes=Buffer.alloc(st.size);
  let offset=0;
  while(offset<bytes.length){
   const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
   assert.ok(count>0,'Truncated recovery snapshot');
   offset+=count;
  }
  return bytes.toString('utf8');
 }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function snapshotText(entries){
 // Preserve original JSON field order, especially the legacy signed v7.105
 // handoff. Its receipt digest hashes JSON.stringify(body), not sorted JSON.
 return JSON.stringify({schema:'palaco.citadel.atelier.stored-recovery-history/1',entries});
}
function readSnapshot(file){
 const raw=readExact(file);
 const parsed=JSON.parse(raw);
 assert.ok(parsed&&Object.getPrototypeOf(parsed)===Object.prototype,'Plain stored history required');
 assert.deepEqual(Object.keys(parsed).sort(),['entries','schema'],'Unexpected stored history fields');
 assert.equal(parsed.schema,'palaco.citadel.atelier.stored-recovery-history/1','Wrong stored history schema');
 assert.ok(Array.isArray(parsed.entries),'Missing stored recovery entries');
 assert.equal(raw,snapshotText(parsed.entries),'Noncanonical stored history encoding');
 return {entries:parsed.entries,snapshot_sha256:sha(raw)};
}
function recover({directory,pins,external_decision_pins,external_conflict_observations,expected_snapshot_sha256}){
 const dir=checkDir(directory),file=path.join(dir,FILE);
 assert.ok(fs.existsSync(file),'Missing committed recovery history');
 const snapshot=readSnapshot(file);
 if(expected_snapshot_sha256!==undefined){
  assert.match(expected_snapshot_sha256,/^[a-f0-9]{64}$/,'Invalid independent snapshot pin');
  assert.equal(snapshot.snapshot_sha256,expected_snapshot_sha256,'Recovery history snapshot pin mismatch');
 }
 const verified=verifyRecoveryHistory({entries:snapshot.entries,pins,external_decision_pins,external_conflict_observations});
 return Object.freeze({...snapshot,verified});
}
function commit({directory,entries,pins,previous_pins,external_decision_pins,external_conflict_observations}){
 const dir=checkDir(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,'Bounded recovery history required');
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256,'Independent recovery genesis required');
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
 let temp=null;
 try{
  fs.writeSync(fdLock,Buffer.from('PALACO v7.113 DRAFT / HOLD / DENY\n'));
  fs.fsyncSync(fdLock);
  if(fs.existsSync(file)){
   assert.ok(previous_pins,'Previous independently pinned recovery head required');
   const old=recover({directory:dir,pins:previous_pins,external_decision_pins,external_conflict_observations});
   assert.equal(entries.length,old.entries.length+1,'Exactly one recovery decision append required');
   for(let i=0;i<old.entries.length;i++){
    assert.equal(canonical(entries[i]),canonical(old.entries[i]),'Historical recovery prefix altered');
   }
   assert.equal(pins.floor_sequence,previous_pins.floor_sequence,'Historical recovery floor revision altered');
   assert.equal(pins.floor_sha256,previous_pins.floor_sha256,'Historical recovery floor pin altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,'New independent history head pin required');
  }else{
   assert.equal(entries.length,1,'Initial recovery history must contain exactly one entry');
   assert.equal(entries[0].previous_sha256,GENESIS_SHA256,'Initial recovery record must follow genesis');
   assert.equal(pins.floor_sequence,1,'Initial recovery history floor must be one');
  }
  const verified=verifyRecoveryHistory({entries,pins,external_decision_pins,external_conflict_observations});
  const raw=snapshotText(entries);
  assert.ok(Buffer.byteLength(raw)<=MAX_BYTES,'Recovery history exceeds storage bound');
  temp=path.join(dir,'.recovery-history-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const tmpFd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
  try{fs.writeFileSync(tmpFd,raw,'utf8');fs.fsyncSync(tmpFd);}finally{fs.closeSync(tmpFd);}
  fs.renameSync(temp,file);temp=null;
  const dirFd=fs.openSync(dir,fs.constants.O_RDONLY);
  try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
  return Object.freeze({head_sha256:verified.head_sha256,record_count:verified.record_count,
   snapshot_sha256:sha(raw),authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
 }finally{
  if(temp!==null){try{fs.unlinkSync(temp);}catch{}}
  fs.closeSync(fdLock);
  // A process crash leaves a lock requiring independent manual review.
  fs.unlinkSync(lock);
 }
}
module.exports={FILE,LOCK,MAX_BYTES,snapshotText,recover,commit};
