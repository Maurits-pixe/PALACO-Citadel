'use strict';
// Cooperative admission gate. Legacy v7.222 direct calls are not mediated.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),D=require('./github-ticket-ledger-v7223.cjs');
const LOCK='ticket-admission-v7224.lock',DOMAIN='PALACO-CITADEL-TICKET-ADMISSION-V7224\0';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain admission record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected admission fields');}
function directory(d){
 assert.equal(typeof d,'string');assert.ok(fs.constants.O_NOFOLLOW,'POSIX storage required');
 const p=path.resolve(d),s=fs.lstatSync(p);assert.ok(s.isDirectory()&&!s.isSymbolicLink()&&(s.mode&0o077)===0,'Private directory required');return fs.realpathSync(p);
}
function stat(f){try{return fs.lstatSync(f,{bigint:true});}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function readExact(f,max){
 const s=stat(f);assert.ok(s&&s.isFile()&&s.nlink===1n&&s.size>0n&&s.size<=BigInt(max),'Invalid or oversized migration file');
 const fd=fs.openSync(f,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const a=fs.fstatSync(fd,{bigint:true});assert.ok(a.isFile()&&a.nlink===1n&&a.size>0n&&a.size<=BigInt(max),'Invalid file descriptor');
  const bytes=Buffer.alloc(Number(a.size));let off=0;while(off<bytes.length){const n=fs.readSync(fd,bytes,off,bytes.length-off,off);assert.ok(n>0,'Truncated migration file');off+=n;}
  const b=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(f,{bigint:true});assert.equal(b.nlink,1n);assert.equal(last.nlink,1n);
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){assert.equal(s[k],a[k],'File changed before read');assert.equal(a[k],b[k],'File changed during read');assert.equal(a[k],last[k],'File path changed');}
  return bytes;
 }finally{fs.closeSync(fd);}
}
function syncDir(d){const fd=fs.openSync(d,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}




function verifyAdmission({directory:dest,input,history,external_pins}){
 const dir=directory(dest),ticket=Q.verifyTicket(input),report=D.verifyHistory(history);
 exact(external_pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
 assert.deepEqual(history.pins,external_pins,'Independent admission anchors mismatch');
 assert.ok(report.position>0,'Signed checkpoint required');
 assert.equal(report.head_sha256,external_pins.head_sha256,'Independent head mismatch');
 assert.equal(Q.storeDigest(dir),ticket.store_sha256,'Ticket store identity mismatch');
 assert.equal(history.policy.store_sha256,ticket.store_sha256,'Checkpoint store mismatch');
 const roles=[...input.history.policy.witnesses,input.observer,...input.time_witnesses];
 for(const w of history.policy.witnesses){
  for(const k of [...roles,...input.trust.excluded_roles])assert.ok(w.id!==k.id&&w.spki_sha256!==k.spki_sha256,'Admission checkpoint role overlap');
 }
 for(const k of roles)assert.ok(history.policy.excluded_roles.some(w=>w.id===k.id&&w.spki_sha256===k.spki_sha256),'Ticket role missing from checkpoint exclusions');
 const entries=history.records.at(-1).payload.entries,entry=entries.find(e=>e.challenge===ticket.challenge);
 assert.ok(entry,'Ticket absent from checkpoint');assert.equal(entry.issued,sha(Buffer.from(JSON.stringify(input.ticket))),'Issued ticket digest mismatch');
 assert.equal(entry.claimed,null,'Historical ticket already consumed');assert.equal(entry.captured,null);assert.equal(entry.closed,null);
 D.audit({directory:dir,history});
 return {dir,ticket,entries,report};
}
function lockIdentity(fd,file){
 const a=fs.fstatSync(fd,{bigint:true}),b=fs.lstatSync(file,{bigint:true});
 assert.ok(a.isFile()&&a.nlink===1n&&b.isFile()&&b.nlink===1n,'Invalid admission lock');
 for(const k of ['dev','ino','size','mtimeNs','ctimeNs'])assert.equal(a[k],b[k],'Admission lock identity changed');
}
function capture({directory:dest,journal_directory,input,history,external_pins}){
 const dir=directory(dest),file=path.join(dir,LOCK),fd=fs.openSync(file,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.224 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);lockIdentity(fd,file);
  const a=verifyAdmission({directory:dir,input,history,external_pins});lockIdentity(fd,file);
  // Fixed legacy capture function, no injectable acquisition callback.
  const result=Q.capture({directory:dir,journal_directory,input});lockIdentity(fd,file);
  const after=D.scanStore({directory:dir,store_sha256:a.ticket.store_sha256});
  assert.equal(after.length,a.entries.length,'Unexpected ticket inventory growth');
  for(let i=0;i<after.length;i++){
   const old=a.entries[i],next=after[i];assert.equal(next.challenge,old.challenge,'Ticket inventory changed');
   if(old.challenge!==a.ticket.challenge)assert.deepEqual(next,old,'Unrelated ticket changed');
   else{
    assert.equal(next.issued,old.issued,'Issued ticket changed');assert.ok(hex(next.claimed),'Missing consumption record');
    assert.equal(next.captured,sha(Buffer.from(JSON.stringify(result.result))),'Capture digest mismatch');assert.equal(next.closed,null,'Unexpected closure');
   }
  }
  const receipt={schema:'palaco.citadel.ticket-admission/1',store_sha256:a.ticket.store_sha256,checkpoint_head_sha256:a.report.head_sha256,challenge:a.ticket.challenge,ticket_sha256:input.external_ticket_sha256,capture_sha256:result.capture_sha256,post_inventory:after,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
  const receipt_sha256=sha(DOMAIN+JSON.stringify(receipt));lockIdentity(fd,file);success=true;
  return Object.freeze({receipt:Object.freeze(receipt),receipt_sha256,status:'CAPTURED_PENDING_EXTERNAL_CHECKPOINT',checkpoint_gate_verified:true,cooperative_writer_lock_verified:true,external_consumption_published:false,global_single_use_verified:false,authorization:'DENY',worker_execution_authorized:false});
 }finally{try{if(success){lockIdentity(fd,file);fs.unlinkSync(file);syncDir(dir);}}finally{fs.closeSync(fd);}}
}
function inspect({directory:dest,history}){
 const dir=directory(dest),s=stat(path.join(dir,LOCK));if(s)assert.ok(s.isFile()&&s.nlink===1n,'Invalid admission lock');
 const report=D.verifyHistory(history);
 // Return audit result only when exact checkpoint matches; otherwise report conflict.
 let match=false;try{D.audit({directory:dir,history});match=true;}catch(e){if(!String(e.message).includes('Live ticket inventory differs from external checkpoint'))throw e;}
 return Object.freeze({checkpoint_head_sha256:report.head_sha256,local_checkpoint_match_verified:match,admission_lock_present:!!s,lock_clearance_approved:false,retry_authorized:false,authorization:'DENY'});
}
module.exports=Object.freeze({LOCK,verifyAdmission,capture,inspect});
