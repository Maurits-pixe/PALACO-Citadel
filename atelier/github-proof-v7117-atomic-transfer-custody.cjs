'use strict';
// v7.117 — bounded single-host atomic local transfer-custody snapshots.
// No remote witness, external pin publication or production authorisation.
// The trust snapshots MUST be authenticated independently of the local store.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_SHA256,verifyTransferHistory}=require('./github-proof-v7116-transfer-custody-ledger.cjs');
const FILE='transfer-custody-v7117.json';
const LOCK='transfer-custody-v7117.lock';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function checkDir(directory){
 assert.equal(typeof directory,'string','Existing transfer ledger directory required');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid transfer ledger directory');
 return dir;
}
function readExact(file){
 const flags=fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0);
 let fd;
 try{
  fd=fs.openSync(file,flags);
  const st=fs.fstatSync(fd);
  assert.ok(st.isFile()&&st.size>0&&st.size<=MAX_BYTES,'Invalid or oversized transfer snapshot');
  const bytes=Buffer.alloc(st.size);
  let offset=0;
  while(offset<bytes.length){
   const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
   assert.ok(count>0,'Truncated transfer custody snapshot');
   offset+=count;
  }
  return bytes.toString('utf8');
 }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function snapshotText(entries){
 // Preserve original JSON field order for legacy v7.105 handoff SHA-256.
 // The custody-ledger entry hash remains domain-separated and canonical.
 return JSON.stringify({schema:'palaco.citadel.atelier.stored-transfer-custody/1',entries});
}
function readSnapshot(file){
 const raw=readExact(file),parsed=JSON.parse(raw);
 assert.ok(parsed&&Object.getPrototypeOf(parsed)===Object.prototype,'Plain stored transfer history required');
 assert.deepEqual(Object.keys(parsed).sort(),['entries','schema'],'Unexpected transfer snapshot fields');
 assert.equal(parsed.schema,'palaco.citadel.atelier.stored-transfer-custody/1','Wrong transfer snapshot schema');
 assert.ok(Array.isArray(parsed.entries),'Missing stored transfer records');
 assert.equal(raw,snapshotText(parsed.entries),'Noncanonical transfer snapshot encoding');
 return {entries:parsed.entries,snapshot_sha256:sha(raw)};
}
function recover({directory,pins,external_transfer_proof_pins,independent_custodian_rosters,
 external_transfer_observations,expected_snapshot_sha256}){
 const dir=checkDir(directory),file=path.join(dir,FILE);
 assert.ok(fs.existsSync(file),'Missing committed transfer custody snapshot');
 const snapshot=readSnapshot(file);
 if(expected_snapshot_sha256!==undefined){
  assert.match(expected_snapshot_sha256,/^[a-f0-9]{64}$/,'Invalid independent transfer snapshot pin');
  assert.equal(snapshot.snapshot_sha256,expected_snapshot_sha256,'Transfer custody snapshot pin mismatch');
 }
 const verified=verifyTransferHistory({entries:snapshot.entries,pins,
  external_transfer_proof_pins,independent_custodian_rosters,external_transfer_observations});
 return Object.freeze({...snapshot,verified});
}
function commit({directory,entries,pins,previous_pins,external_transfer_proof_pins,
 independent_custodian_rosters,external_transfer_observations}){
 const dir=checkDir(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,'Bounded transfer history required');
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256,'Independent transfer genesis required');
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
 let temp=null;
 try{
  fs.writeSync(fdLock,Buffer.from('PALACO v7.117 DRAFT / HOLD / DENY\n'));
  fs.fsyncSync(fdLock);
  if(fs.existsSync(file)){
   assert.ok(previous_pins,'Previous independently pinned custody head required');
   const old=recover({directory:dir,pins:previous_pins,external_transfer_proof_pins,
    independent_custodian_rosters,external_transfer_observations});
   assert.equal(entries.length,old.entries.length+1,'Exactly one transfer custody append required');
   for(let i=0;i<old.entries.length;i++)
    assert.equal(canonical(entries[i]),canonical(old.entries[i]),'Historical custody prefix altered');
   assert.equal(pins.floor_sequence,previous_pins.floor_sequence,'Historical custody floor sequence altered');
   assert.equal(pins.floor_sha256,previous_pins.floor_sha256,'Historical custody floor pin altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,'New independent custody head required');
  }else{
   assert.equal(entries.length,1,'Initial custody snapshot must contain exactly one entry');
   assert.equal(entries[0].previous_sha256,GENESIS_SHA256,'Initial custody record must follow genesis');
   assert.equal(pins.floor_sequence,1,'Initial custody floor sequence must be one');
  }
  const verified=verifyTransferHistory({entries,pins,external_transfer_proof_pins,
   independent_custodian_rosters,external_transfer_observations});
  const raw=snapshotText(entries);
  assert.ok(Buffer.byteLength(raw)<=MAX_BYTES,'Transfer custody snapshot exceeds storage bound');
  temp=path.join(dir,'.transfer-custody-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
  try{fs.writeFileSync(fd,raw,{encoding:'utf8'});fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);temp=null;
  const dirFd=fs.openSync(dir,fs.constants.O_RDONLY);
  try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
  return Object.freeze({head_sha256:verified.head_sha256,transfer_count:verified.transfer_count,
   snapshot_sha256:sha(raw),authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
 }finally{
  if(temp!==null){try{fs.unlinkSync(temp);}catch{}}
  fs.closeSync(fdLock);
  // An unclean process crash leaves a lock; never steal it automatically.
  fs.unlinkSync(lock);
 }
}
module.exports={FILE,LOCK,MAX_BYTES,snapshotText,recover,commit};
