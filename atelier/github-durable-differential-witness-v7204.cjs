'use strict';
// A single local registry, fixed witness policy, caller-supplied historical anchors.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const W=require('./github-portable-differential-witness-v7203.cjs');
const DOMAIN='PALACO-CITADEL-DURABLE-WITNESS-V7204\0',MAX_RECORDS=32,MAX_BYTES=192*1024,LOCK='differential-witness-v7204.lock';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,o)=>sha(DOMAIN+kind+'\0'+JSON.stringify(o));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain registry record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected registry fields');}
function genesisFor(policy){
 exact(policy,['registry_id','witness_roster_sha256','excluded_roles']);
 assert.ok(typeof policy.registry_id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(policy.registry_id)&&hex(policy.witness_roster_sha256),'Invalid registry policy');
 assert.ok(Array.isArray(policy.excluded_roles)&&policy.excluded_roles.length<=256,'Excluded role budget');
 const ids=new Set(),keys=new Set();
 for(const m of policy.excluded_roles){exact(m,['id','spki_sha256']);assert.ok(typeof m.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(m.id)&&hex(m.spki_sha256),'Invalid excluded role');assert.ok(!ids.has(m.id)&&!keys.has(m.spki_sha256),'Duplicate excluded role');ids.add(m.id);keys.add(m.spki_sha256);}
 return hash('genesis',policy);
}
function recordDigest(r){return hash('record',r);}
function decodeBundle(s){
 assert.ok(typeof s==='string'&&s.length>0&&s.length<=Math.ceil(W.MAX_BYTES*4/3)&&/^[A-Za-z0-9_-]+$/.test(s),'Invalid encoded bundle');
 const b=Buffer.from(s,'base64url');assert.equal(b.toString('base64url'),s,'Noncanonical encoded bundle');return b;
}
function validate(policy,encoded,anchor){
 assert.equal(anchor.trust.witness_roster_sha256,policy.witness_roster_sha256,'Witness policy changed');
 assert.deepEqual(anchor.trust.excluded_roles,policy.excluded_roles,'Excluded role policy changed');
 const bytes=decodeBundle(encoded),r=W.verifyBundle(bytes,anchor),p=anchor.trust.excerpt_pins;
 return {report:r,challenge:anchor.trust.challenge,job:JSON.stringify([p.repository,p.run_id,p.run_attempt,p.job_id]),bundle_sha256:r.bundle_sha256,receipt_sha256:r.receipt_sha256};
}
function build(policy,position,previous_sha256,bundle,anchor){
 const v=validate(policy,bundle,anchor);
 const r={schema:'palaco.citadel.durable-differential-witness/1',registry_id:policy.registry_id,position,previous_sha256,challenge:v.challenge,job_identity:v.job,bundle_sha256:v.bundle_sha256,receipt_sha256:v.receipt_sha256,bundle};
 assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Record byte budget');return r;
}
function replay({policy,records,anchors,pins,external_observations}){
 const genesis=genesisFor(policy);
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
 assert.equal(pins.genesis_sha256,genesis,'Genesis mismatch');
 assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent head and floor required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS&&Array.isArray(anchors)&&anchors.length===records.length,'Registry record or anchor budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 let head=genesis;const heads=[head],challenges=new Set(),jobs=new Set(),receipts=new Set();
 for(let i=0;i<records.length;i++){
  const r=records[i];exact(r,['schema','registry_id','position','previous_sha256','challenge','job_identity','bundle_sha256','receipt_sha256','bundle']);
  assert.deepEqual(r,build(policy,i+1,head,r.bundle,anchors[i]),'Registry record mismatch');
  assert.ok(!challenges.has(r.challenge),'Challenge replay');assert.ok(!jobs.has(r.job_identity),'Conflicting or duplicate CI job attestation');assert.ok(!receipts.has(r.receipt_sha256),'Receipt replay');
  challenges.add(r.challenge);jobs.add(r.job_identity);receipts.add(r.receipt_sha256);head=recordDigest(r);heads.push(head);
 }
 assert.equal(head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting external observation');}
 return {head,position:records.length,challenges,jobs,receipts};
}
function proposal({history,bundle_bytes,anchor}){
 const s=replay(history);assert.ok(s.position<MAX_RECORDS,'Registry record budget');
 assert.ok(Buffer.isBuffer(bundle_bytes)&&bundle_bytes.length<=W.MAX_BYTES,'Bundle byte budget');
 const r=build(history.policy,s.position+1,s.head,bundle_bytes.toString('base64url'),anchor);
 assert.ok(!s.challenges.has(r.challenge),'Challenge replay');assert.ok(!s.jobs.has(r.job_identity),'Conflicting or duplicate CI job attestation');assert.ok(!s.receipts.has(r.receipt_sha256),'Receipt replay');return r;
}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-durable-differential-witness/1',position:s.position,head_sha256:s.head,unique_challenges:s.challenges.size,unique_ci_jobs:s.jobs.size,unique_receipts:s.receipts.size,
 registry_local_replay_checked:true,global_challenge_freshness_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,github_origin_cryptographically_verified:false,
 operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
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
const name=i=>'differential-witness-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('differential-witness-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Registry record budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected registry record');const b=readExact(path.join(dir,n),MAX_BYTES),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact registry encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid registry lock');
 const r=verifyHistory({...trust,records:readRecords(dir)}),after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid registry lock');
 return Object.freeze({...r,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.204 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.deepEqual(trust.policy,previous_trust.policy,'Registry policy changed');
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  assert.deepEqual(trust.anchors.slice(0,old.length),previous_trust.anchors,'External anchor prefix changed');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.differential-witness-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,proposal,verifyHistory,append,recover});
