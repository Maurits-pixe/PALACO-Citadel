'use strict';
// Separate checkpoint receipt register, no authority or remote custody activation.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const L=require('./github-authority-event-ledger-v7184.cjs'),C=require('./github-offline-checkpoint-v7179.cjs');
const DOMAIN='PALACO-CITADEL-INDEPENDENT-EVENT-CHECKPOINT-V7185\0',LOCK='event-checkpoint-v7185.lock',MAX_RECEIPTS=L.MAX_EVENTS,MAX_BYTES=1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain checkpoint record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected checkpoint fields');}
function genesisFor(event_genesis_sha256,roster){assert.ok(hex(event_genesis_sha256),'Event genesis required');return hash('genesis',{event_genesis_sha256,witness_roster_sha256:C.rosterDigest(roster)});}
function payloadFor({report,event_genesis_sha256,previous_sha256,roster,emergency_trust_sha256}){
 assert.ok(hex(event_genesis_sha256)&&hex(previous_sha256)&&hex(emergency_trust_sha256),'Invalid checkpoint context');
 assert.ok(Number.isSafeInteger(report.position)&&report.position>=1&&report.position<=MAX_RECEIPTS,'Invalid checkpoint position');
 return {schema:'palaco.citadel.independent-event-checkpoint/1',position:report.position,previous_sha256,event_genesis_sha256,event_head_sha256:report.head_sha256,
 archive_head_sha256:report.archive_head_sha256,authority_revision:report.authority_revision,checkpoint_revision:report.checkpoint_revision,ledger_sequence:report.ledger_sequence,
 verified_report_sha256:hash('event-report',report),emergency_trust_sha256,witness_roster_sha256:C.rosterDigest(roster),
 scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(p){return Buffer.from(DOMAIN+'receipt\0'+JSON.stringify(p));}
function receiptDigest(r){return hash('receipt',r);}
function verifyPair(p,sigs,roster){
 assert.ok(Array.isArray(sigs)&&sigs.length===2,'Two independent checkpoint signatures required');
 for(let i=0;i<2;i++){const w=roster[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Checkpoint identity mismatch');assert.equal(s.spki_sha256,w.spki_sha256,'Checkpoint key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid checkpoint signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(p),crypto.createPublicKey(w.public_key_pem),b),'Checkpoint signature rejected');}
}
function prepare(history,roster){
 const trace=L.checkpointTrace(history);C.rosterDigest(roster);
 for(const w of roster)for(const m of trace.roles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Independent checkpoint overlaps historical role');
 const genesis=genesisFor(history.pins.genesis_sha256,roster);
 let n=0;
 const contexts=trace.reports.map((report,i)=>{
  if(history.events[i].change.kind==='EMERGENCY')n++;
  return {report,event_genesis_sha256:history.pins.genesis_sha256,roster,emergency_trust_sha256:hash('emergency-trust-prefix',history.external_emergency_trust.slice(0,n))};
 });
 return {trace,genesis,contexts};
}
function proposal({history,roster,position,previous_sha256}){
 const p=prepare(history,roster);assert.ok(Number.isSafeInteger(position)&&position>=1&&position<=p.contexts.length,'Invalid checkpoint position');
 return payloadFor({...p.contexts[position-1],previous_sha256});
}
function verifyHistory({history,roster,receipts,pins,external_observations}){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256','witness_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256','witness_roster_sha256'].every(k=>hex(pins[k])),'Independent checkpoint anchors required');
 assert.equal(C.rosterDigest(roster),pins.witness_roster_sha256,'Witness roster anchor mismatch');
 const p=prepare(history,roster);assert.equal(p.genesis,pins.genesis_sha256,'Checkpoint genesis mismatch');
 assert.ok(Array.isArray(receipts)&&receipts.length===p.contexts.length&&receipts.length<=MAX_RECEIPTS,'Every event requires a checkpoint receipt');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=receipts.length,'Invalid checkpoint floor');
 let head=p.genesis;const positions=new Map([[0,head]]);
 for(let i=0;i<receipts.length;i++){
  const r=receipts[i];exact(r,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Receipt byte budget');
  const expected=payloadFor({...p.contexts[i],previous_sha256:head});assert.deepEqual(r.payload,expected,'Checkpoint payload mismatch');
  verifyPair(expected,r.signatures,roster);head=receiptDigest(r);positions.set(i+1,head);
 }
 assert.equal(head,pins.head_sha256,'Checkpoint head mismatch');assert.equal(positions.get(pins.floor_position),pins.floor_sha256,'Checkpoint floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const r of external_observations){
  exact(r,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Observation byte budget');
  const pos=r.payload.position;assert.ok(Number.isSafeInteger(pos)&&pos>=1&&pos<=receipts.length,'Future checkpoint observation');
  verifyPair(r.payload,r.signatures,roster);
  assert.deepEqual(r,receipts[pos-1],'Conflicting signed checkpoint observation');
 }
 return Object.freeze({schema:'palaco.citadel.verified-independent-event-checkpoints/1',position:receipts.length,head_sha256:head,event_head_sha256:p.trace.report.head_sha256,
  event_genesis_sha256:history.pins.genesis_sha256,witness_roster_sha256:pins.witness_roster_sha256,checkpoint_signatures_verified:receipts.length*2,
  event_signatures_verified:p.trace.report.event_signatures_verified,external_anchor_persistence_verified:false,independent_organizations_verified:false,remote_storage_verified:false,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
function directory(d){
 assert.equal(typeof d,'string');assert.ok(fs.constants.O_NOFOLLOW,'POSIX storage required');
 const p=path.resolve(d),s=fs.lstatSync(p);assert.ok(s.isDirectory()&&!s.isSymbolicLink(),'Invalid private directory');return fs.realpathSync(p);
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




const name=i=>'event-checkpoint-'+String(i).padStart(4,'0')+'.json';
function readReceipts(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('event-checkpoint-')&&n!==LOCK).sort();
 assert.ok(names.length<=MAX_RECEIPTS,'Receipt count budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected receipt file');
 const b=readExact(path.join(dir,n),MAX_BYTES),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);
 assert.equal(JSON.stringify(r),text,'Non-exact receipt encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid receipt lock');
 const report=verifyHistory({...trust,receipts:readReceipts(dir)});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid receipt lock');
 return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,receipt,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.185 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readReceipts(dir);assert.ok(previous_trust,'Independent previous checkpoint anchors required');verifyHistory({...previous_trust,receipts:old});
  for(const k of ['genesis_sha256','witness_roster_sha256'])assert.equal(trust.pins[k],previous_trust.pins[k],'Checkpoint anchor changed');
  assert.deepEqual(trust.roster,previous_trust.roster,'Witness roster changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Checkpoint floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Checkpoint floor changed');
  const a=previous_trust.history,b=trust.history;
  assert.equal(b.events.length,a.events.length+1,'Exactly one event append required');
  assert.deepEqual(b.events.slice(0,a.events.length),a.events,'Event prefix changed');
  assert.deepEqual(b.migration_input,a.migration_input,'Migration trust changed');assert.deepEqual(b.genesis,a.genesis,'Authority genesis changed');
  assert.deepEqual(b.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
  assert.ok(b.pins.floor_position>=a.pins.floor_position,'Event floor regression');
  if(b.pins.floor_position===a.pins.floor_position)assert.equal(b.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
  const all=[...old,receipt],report=verifyHistory({...trust,receipts:all});
  const raw=Buffer.from(JSON.stringify(receipt));assert.ok(raw.length<=MAX_BYTES,'Receipt byte budget');
  const temp=path.join(dir,'.event-checkpoint-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged receipt differs');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readReceipts(dir),all,'Published receipts differ');success=true;
  return Object.freeze({...report,receipt_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_RECEIPTS,genesisFor,payloadFor,proposal,messageFor,receiptDigest,verifyHistory,append,recover};
