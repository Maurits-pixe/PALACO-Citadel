'use strict';
// v7.124 — bounded single-host atomic storage for historical signed archive receipts.
// Independent trust anchors are mandatory; no remote publication or release.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_SHA256,verifyArchiveReceiptHistory}=
 require('./github-proof-v7123-independent-archive-receipt-ledger.cjs');
const FILE='historical-archive-receipts-v7124.json';
const LOCK='historical-archive-receipts-v7124.lock';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function checkDir(directory){
 assert.equal(typeof directory,'string','Existing receipt history directory required');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid archive receipt history directory');
 return dir;
}
function readExact(file){
 const flags=fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0);
 let fd;
 try{
  fd=fs.openSync(file,flags);
  const st=fs.fstatSync(fd);
  assert.ok(st.isFile()&&st.size>0&&st.size<=MAX_BYTES,
   'Invalid or oversized historical archive receipt snapshot');
  const bytes=Buffer.alloc(st.size);let offset=0;
  while(offset<bytes.length){
   const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
   assert.ok(count>0,'Truncated historical archive receipt snapshot');
   offset+=count;
  }
  return bytes.toString('utf8');
 }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function snapshotText(entries){
 // Preserve original v7.105 JSON.stringify field insertion order.
 return JSON.stringify({schema:'palaco.citadel.atelier.stored-archive-receipt-history/1',entries});
}
function readSnapshot(file){
 const raw=readExact(file),parsed=JSON.parse(raw);
 assert.ok(parsed&&Object.getPrototypeOf(parsed)===Object.prototype,
  'Plain stored archival receipt history required');
 assert.deepEqual(Object.keys(parsed).sort(),['entries','schema'],
  'Unexpected stored archival receipt fields');
 assert.equal(parsed.schema,'palaco.citadel.atelier.stored-archive-receipt-history/1',
  'Wrong stored archival receipt schema');
 assert.ok(Array.isArray(parsed.entries),'Missing historical original signed receipts');
 assert.equal(raw,snapshotText(parsed.entries),'Historical receipt snapshot encoding changed');
 return {entries:parsed.entries,snapshot_sha256:sha(raw)};
}
function recover({directory,pins,external_original_receipt_pins,
 independent_archival_witness_rosters,external_receipt_observations,
 expected_snapshot_sha256}){
 const dir=checkDir(directory),file=path.join(dir,FILE);
 assert.ok(fs.existsSync(file),'Missing committed historical archive receipt snapshot');
 const snapshot=readSnapshot(file);
 if(expected_snapshot_sha256!==undefined){
  assert.match(expected_snapshot_sha256,/^[a-f0-9]{64}$/,
   'Invalid independent archival receipt snapshot hash');
  assert.equal(snapshot.snapshot_sha256,expected_snapshot_sha256,
   'Historical archival receipt snapshot SHA mismatch');
 }
 const verified=verifyArchiveReceiptHistory({entries:snapshot.entries,pins,
  external_original_receipt_pins,independent_archival_witness_rosters,
  external_receipt_observations});
 return Object.freeze({...snapshot,verified});
}
function commit({directory,entries,pins,previous_pins,external_original_receipt_pins,
 independent_archival_witness_rosters,external_receipt_observations}){
 const dir=checkDir(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded receipt history required');
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256,
  'Independent archive receipt genesis required');
 const lockFd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
 let temp=null;
 try{
  fs.writeSync(lockFd,Buffer.from('PALACO v7.124 DRAFT / HOLD / DENY\n'));
  fs.fsyncSync(lockFd);
  if(fs.existsSync(file)){
   assert.ok(previous_pins,'Previous independently pinned archival receipt head required');
   const prior=recover({directory:dir,pins:previous_pins,external_original_receipt_pins,
    independent_archival_witness_rosters,external_receipt_observations});
   assert.equal(entries.length,prior.entries.length+1,
    'Exactly one signed archival receipt append required');
   for(let i=0;i<prior.entries.length;i++)
    assert.equal(canonical(entries[i]),canonical(prior.entries[i]),
     'Historical archive receipt prefix altered');
   assert.equal(pins.floor_sequence,previous_pins.floor_sequence,
    'Historical archive receipt floor sequence altered');
   assert.equal(pins.floor_sha256,previous_pins.floor_sha256,
    'Historical archive receipt floor digest altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,
    'Fresh independently pinned archive receipt head required');
  }else{
   assert.equal(entries.length,1,'Initial archive receipt snapshot must contain exactly one entry');
   assert.equal(entries[0].previous_sha256,GENESIS_SHA256,
    'Initial archival receipt entry must follow genesis');
   assert.equal(pins.floor_sequence,1,'Initial archival receipt floor must be one');
  }
  const verified=verifyArchiveReceiptHistory({entries,pins,external_original_receipt_pins,
   independent_archival_witness_rosters,external_receipt_observations});
  const raw=snapshotText(entries);
  assert.ok(Buffer.byteLength(raw)<=MAX_BYTES,'Historical archive receipt snapshot exceeds bound');
  temp=path.join(dir,'.archive-receipts-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const fd=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
  try{fs.writeFileSync(fd,raw,{encoding:'utf8'});fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(temp,file);temp=null;
  const dirFd=fs.openSync(dir,fs.constants.O_RDONLY);
  try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
  return Object.freeze({head_sha256:verified.head_sha256,receipt_count:verified.receipt_count,
   snapshot_sha256:sha(raw),authorization:'DENY',release_approved:false,
   go13:'DRAFT / HOLD / DENY'});
 }finally{
  if(temp!==null){try{fs.unlinkSync(temp);}catch{}}
  fs.closeSync(lockFd);
  // An unclean process crash leaves a lock. Never steal it automatically.
  fs.unlinkSync(lock);
 }
}
module.exports={FILE,LOCK,MAX_BYTES,snapshotText,recover,commit};
