'use strict';
// v7.131 — single-host, bounded atomic recovery custody receipt history.
// Never grants GO, clears crash locks or publishes external trust anchors.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {GENESIS_SHA256,verifyRecoveryCustodyReceiptHistory}=
 require('./github-proof-v7130-recovery-custody-receipt-history.cjs');
const FILE='recovery-custody-receipts-v7131.json';
const LOCK='recovery-custody-receipts-v7131.lock';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function checkDir(directory){
 assert.equal(typeof directory,'string','Existing recovery custody storage directory required');
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid recovery custody storage directory');
 return dir;
}
function readExact(file){
 const flags=fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0);
 let fd;
 try{
  fd=fs.openSync(file,flags);
  const st=fs.fstatSync(fd);
  assert.ok(st.isFile()&&st.size>0&&st.size<=MAX_BYTES,
   'Invalid or oversized recovery custody snapshot');
  const bytes=Buffer.alloc(st.size);let offset=0;
  while(offset<bytes.length){
   const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
   assert.ok(count>0,'Truncated recovery custody snapshot');offset+=count;
  }
  return bytes.toString('utf8');
 }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function snapshotText(entries){
 // Keep original nested signed JSON key order immutable.
 return JSON.stringify({schema:'palaco.citadel.atelier.stored-recovery-custody-history/1',entries});
}
function readSnapshot(file){
 const raw=readExact(file),parsed=JSON.parse(raw);
 assert.ok(parsed&&Object.getPrototypeOf(parsed)===Object.prototype,
  'Plain stored recovery custody history required');
 assert.deepEqual(Object.keys(parsed).sort(),['entries','schema'],
  'Unexpected stored recovery custody fields');
 assert.equal(parsed.schema,'palaco.citadel.atelier.stored-recovery-custody-history/1',
  'Wrong stored recovery custody schema');
 assert.ok(Array.isArray(parsed.entries),'Missing signed original recovery custody entries');
 assert.equal(raw,snapshotText(parsed.entries),
  'Noncanonical recovery custody snapshot encoding');
 return {entries:parsed.entries,snapshot_sha256:sha(raw)};
}
function recover({directory,pins,external_original_receipt_pins,
 independent_historical_custody_witness_rosters,external_receipt_observations,
 expected_snapshot_sha256}){
 const dir=checkDir(directory),file=path.join(dir,FILE);
 assert.ok(fs.existsSync(file),'Missing committed recovery custody snapshot');
 const snapshot=readSnapshot(file);
 if(expected_snapshot_sha256!==undefined){
  assert.match(expected_snapshot_sha256,/^[a-f0-9]{64}$/,
   'Invalid independent recovery custody snapshot pin');
  assert.equal(snapshot.snapshot_sha256,expected_snapshot_sha256,
   'Recovery custody snapshot digest differs from independent pin');
 }
 const verified=verifyRecoveryCustodyReceiptHistory({entries:snapshot.entries,pins,
  external_original_receipt_pins,independent_historical_custody_witness_rosters,
  external_receipt_observations});
 return Object.freeze({...snapshot,verified});
}
function commit({directory,entries,pins,previous_pins,external_original_receipt_pins,
 independent_historical_custody_witness_rosters,external_receipt_observations}){
 const dir=checkDir(directory),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded recovery custody receipt history required');
 assert.ok(pins&&pins.genesis_sha256===GENESIS_SHA256,
  'Independent recovery custody genesis required');
 const fdLock=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY,0o600);
 let temp=null;
 try{
  fs.writeSync(fdLock,Buffer.from('PALACO v7.131 DRAFT / HOLD / DENY\n'));
  fs.fsyncSync(fdLock);
  if(fs.existsSync(file)){
   assert.ok(previous_pins,'Previous independently pinned recovery custody head required');
   const prior=recover({directory:dir,pins:previous_pins,external_original_receipt_pins,
    independent_historical_custody_witness_rosters,external_receipt_observations});
   assert.equal(entries.length,prior.entries.length+1,
    'Exactly one signed recovery custody receipt append required');
   for(let i=0;i<prior.entries.length;i++)
    assert.equal(canonical(entries[i]),canonical(prior.entries[i]),
     'Historical recovery custody prefix altered');
   assert.equal(pins.floor_sequence,previous_pins.floor_sequence,
    'Historical recovery custody floor sequence altered');
   assert.equal(pins.floor_sha256,previous_pins.floor_sha256,
    'Historical recovery custody floor hash altered');
   assert.notEqual(pins.head_sha256,previous_pins.head_sha256,
    'Fresh independently pinned recovery custody head required');
  }else{
   assert.equal(entries.length,1,'Initial recovery custody snapshot must contain exactly one entry');
   assert.equal(entries[0].previous_sha256,GENESIS_SHA256,
    'Initial recovery custody entry must follow genesis');
   assert.equal(pins.floor_sequence,1,'Initial recovery custody floor must be one');
  }
  const verified=verifyRecoveryCustodyReceiptHistory({entries,pins,
   external_original_receipt_pins,independent_historical_custody_witness_rosters,
   external_receipt_observations});
  const raw=snapshotText(entries);
  assert.ok(Buffer.byteLength(raw)<=MAX_BYTES,'Recovery custody snapshot exceeds storage bound');
  temp=path.join(dir,'.recovery-custody-'+crypto.randomBytes(16).toString('hex')+'.tmp');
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
  fs.closeSync(fdLock);
  // A crash leaves an unresolved lock; it is never auto-stolen or cleared.
  fs.unlinkSync(lock);
 }
}
module.exports={FILE,LOCK,MAX_BYTES,snapshotText,recover,commit};
