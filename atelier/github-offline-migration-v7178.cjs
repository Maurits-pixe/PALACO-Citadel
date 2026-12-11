'use strict';
// One-time no-clobber offline archive publication, private quiescent POSIX directories.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {verifyReplicas}=require('./github-recovery-replica-v7177.cjs');
const {FILE:SOURCE,LOCK:SOURCE_LOCK,MAX_TOTAL}=require('./github-recovery-custody-ledger-v7176.cjs');
const {MAX_BYTES}=require('./github-atomic-constitutional-registry-v7174.cjs');
const {MAX_LOCK_BYTES}=require('./github-constitutional-recovery-v7175.cjs');
const FILE='offline-recovery-custody-v7178.json',LOCK='offline-recovery-custody-v7178.lock';
const SCHEMA='palaco.citadel.offline-recovery-migration/1',MAX_BUNDLE=64*1024*1024,MAX_ARCHIVES=64;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain migration record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected migration fields');}
function bounded(b,max){assert.ok(Buffer.isBuffer(b)&&Object.getPrototypeOf(b)===Buffer.prototype&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype&&b.length<=max,'Invalid migration bytes');return Buffer.from(b);}
function encode64(b,max){return bounded(b,max).toString('base64');}
function decode64(s,max){assert.ok(typeof s==='string'&&s.length<=4*Math.ceil(max/3),'Encoded byte budget');const b=Buffer.from(s,'base64');assert.ok(b.length<=max&&b.toString('base64')===s,'Noncanonical base64');return b;}
function evidence(input){
 assert.ok(Array.isArray(input.archives)&&input.archives.length>=1&&input.archives.length<=MAX_ARCHIVES,'Archive count');
 return {ledger_base64:encode64(input.ledger_bytes,MAX_TOTAL),archives:input.archives.map(a=>{
  exact(a,['snapshot_bytes','lock_bytes','payload','witnesses','signatures']);
  return {snapshot_base64:encode64(a.snapshot_bytes,MAX_BYTES),lock_base64:a.lock_bytes===null?null:encode64(a.lock_bytes,MAX_LOCK_BYTES),
   payload:a.payload,witnesses:a.witnesses,signatures:a.signatures};
 })};
}
function encodeBundle({replicas,external_roster}){
 assert.ok(Array.isArray(replicas)&&replicas.length===2,'Two replica inputs required');
 const a=evidence(replicas[0].input),b=evidence(replicas[1].input);
 assert.equal(JSON.stringify(a),JSON.stringify(b),'Replica evidence bytes differ');
 const value={schema:SCHEMA,evidence:a,roster:external_roster,receipts:replicas.map(r=>({payload:r.payload,signature:r.signature}))};
 const raw=Buffer.from(JSON.stringify(value),'utf8');assert.ok(raw.length>0&&raw.length<=MAX_BUNDLE,'Bundle byte budget');return raw;
}
function decodeBundle(raw,expected){
 const bytes=bounded(raw,MAX_BUNDLE);assert.ok(bytes.length>0&&hex(expected)&&sha(bytes)===expected,'External bundle digest mismatch');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),v=JSON.parse(text);
 exact(v,['schema','evidence','roster','receipts']);assert.equal(v.schema,SCHEMA);
 assert.equal(JSON.stringify(v),text,'Non-exact bundle encoding');
 exact(v.evidence,['ledger_base64','archives']);
 assert.ok(Array.isArray(v.evidence.archives)&&v.evidence.archives.length>=1&&v.evidence.archives.length<=MAX_ARCHIVES,'Archive count');
 assert.ok(Array.isArray(v.receipts)&&v.receipts.length===2,'Two original replica receipts required');
 for(const r of v.receipts)exact(r,['payload','signature']);
 const archives=v.evidence.archives.map(a=>{exact(a,['snapshot_base64','lock_base64','payload','witnesses','signatures']);
  return {snapshot_bytes:decode64(a.snapshot_base64,MAX_BYTES),lock_bytes:a.lock_base64===null?null:decode64(a.lock_base64,MAX_LOCK_BYTES),payload:a.payload,witnesses:a.witnesses,signatures:a.signatures};});
 return {v,ledger_bytes:decode64(v.evidence.ledger_base64,MAX_TOTAL),archives};
}
function replay(raw,trust){
 exact(trust,['expected_bundle_sha256','external_anchors','external_archive_trust','external_roster_sha256','external_challenge','external_observations']);
 const {v,ledger_bytes,archives}=decodeBundle(raw,trust.expected_bundle_sha256);
 const input={ledger_bytes,archives,external_anchors:trust.external_anchors,external_archive_trust:trust.external_archive_trust};
 const verified=verifyReplicas({replicas:v.receipts.map(r=>({...r,input})),external_roster:v.roster,
  external_roster_sha256:trust.external_roster_sha256,external_challenge:trust.external_challenge,external_observations:trust.external_observations});
 return {ledger_bytes,report:Object.freeze({...verified,schema:'palaco.citadel.verified-offline-migration/1',
  bundle_sha256:trust.expected_bundle_sha256,bundle_byte_count:raw.length,original_replica_receipts_verified:2,
  physical_custody_verified:false,remote_storage_verified:false,external_anchor_persistence_verified:false,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false})};
}
function verifyBundle({bytes,trust}){return replay(bytes,trust).report;}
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
function sourceMatches(d,expected){
 assert.ok(!stat(path.join(d,SOURCE_LOCK)),'Source writer lock present');
 assert.deepEqual(readExact(path.join(d,SOURCE),MAX_TOTAL),expected,'Original ledger bytes differ');
 assert.ok(!stat(path.join(d,SOURCE_LOCK)),'Source writer lock present');
}
function recover({destination_directory,trust}){
 const dir=directory(destination_directory),lock=path.join(dir,LOCK),before=stat(lock);
 if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid migration lock');
 const bytes=readExact(path.join(dir,FILE),MAX_BUNDLE),report=verifyBundle({bytes,trust});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid migration lock');
 return Object.freeze({...report,migration_lock_present:!!(before||after),current_source_state_verified:false});
}
function migrate({source_directory,destination_directory,bytes,trust}){
 const source=directory(source_directory),dir=directory(destination_directory);
 assert.notEqual(source,dir,'Separate destination required');
 const raw=bounded(bytes,MAX_BUNDLE),{ledger_bytes,report}=replay(raw,trust);
 sourceMatches(source,ledger_bytes);
 const file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(!stat(file),'Migration destination already exists');
 const fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.178 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  assert.ok(!stat(file),'Migration destination already exists');
  const temp=path.join(dir,'.offline-recovery-'+crypto.randomBytes(16).toString('hex')+'.tmp');
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BUNDLE),raw,'Staged bundle differs');
  sourceMatches(source,ledger_bytes);
  // POSIX link is atomic and refuses an existing target; no overwrite rename.
  fs.linkSync(temp,file);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readExact(file,MAX_BUNDLE),raw,'Published bundle differs');
  sourceMatches(source,ledger_bytes);
  success=true;
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
 return Object.freeze({...report,migration_published:true,source_bytes_matched:true,source_unchanged_under_quiescent_assumption:true});
}
module.exports={FILE,LOCK,MAX_BUNDLE,encodeBundle,verifyBundle,migrate,recover};
