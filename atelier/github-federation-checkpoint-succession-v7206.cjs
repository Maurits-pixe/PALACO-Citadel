'use strict';
// Fixed federation catalog, append-only snapshots, independent pins. Review only.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const C=require('./github-cross-registry-checkpoint-v7205.cjs'),R=require('./github-durable-differential-witness-v7204.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-CHECKPOINT-SUCCESSION-V7206\0',MAX_RECORDS=16,MAX_BYTES=64*1024,LOCK='federation-checkpoint-v7206.lock';
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain succession record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected succession fields');}
function genesisFor(policy){
 exact(policy,['federation_id','catalog','checkpoint_witnesses','excluded_roles']);
 assert.ok(typeof policy.federation_id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(policy.federation_id),'Invalid federation identity');
 assert.ok(Array.isArray(policy.catalog)&&policy.catalog.length>=1&&policy.catalog.length<=C.MAX_REGISTRIES,'Catalog budget');
 const cp=governanceDigest(policy.checkpoint_witnesses);
 assert.ok(Array.isArray(policy.excluded_roles)&&policy.excluded_roles.length<=256,'Excluded role budget');
 const ids=new Set(),keys=new Set();
 for(const m of policy.excluded_roles){exact(m,['id','spki_sha256']);assert.ok(typeof m.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(m.id)&&hex(m.spki_sha256),'Invalid excluded role');assert.ok(!ids.has(m.id)&&!keys.has(m.spki_sha256),'Duplicate excluded role');ids.add(m.id);keys.add(m.spki_sha256);}
 let last='';
 for(const c of policy.catalog){
  exact(c,['policy','witnesses']);R.genesisFor(c.policy);assert.ok(c.policy.registry_id>last,'Catalog order or duplicate');last=c.policy.registry_id;
  assert.equal(governanceDigest(c.witnesses),c.policy.witness_roster_sha256,'Source roster mismatch');
  for(const a of policy.checkpoint_witnesses)for(const b of [...c.witnesses,...c.policy.excluded_roles,...policy.excluded_roles])assert.ok(a.id!==b.id&&a.spki_sha256!==b.spki_sha256,'Checkpoint witness overlap');
 }
 return hash('genesis',{policy,checkpoint_roster_sha256:cp});
}
function recordDigest(r){return hash('record',r);}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'succession\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function state(policy){const genesis=genesisFor(policy);return {genesis,head:genesis,position:0,previous:null,used:new Set()};}
function prepare(policy,s,snapshot){
 assert.ok(s.position<MAX_RECORDS,'Checkpoint succession budget');
 exact(snapshot,['histories','checkpoint_witnesses','trust','receipt','external_receipt_sha256','external_observations']);
 assert.deepEqual(snapshot.checkpoint_witnesses,policy.checkpoint_witnesses,'Checkpoint roster changed');
 assert.deepEqual(snapshot.trust.excluded_roles,policy.excluded_roles,'Exclusion policy changed');
 assert.deepEqual(snapshot.trust.catalog.map(c=>({policy:c.policy,witnesses:c.witnesses})),policy.catalog,'Federation catalog changed');
 const r=C.verifyCheckpoint(snapshot),challenge=snapshot.trust.challenge;
 assert.ok(!s.used.has(challenge),'Checkpoint challenge replay');
 for(const h of snapshot.histories)for(const entry of h.records)assert.ok(!s.used.has(entry.challenge),'Source challenge overlaps historical checkpoint');
 if(s.previous){
  for(let i=0;i<snapshot.histories.length;i++){
   const a=s.previous.histories[i],b=snapshot.histories[i];
   assert.ok(b.records.length>=a.records.length,'Registry rollback');
   assert.deepEqual(b.records.slice(0,a.records.length),a.records,'Historical record prefix changed');
   assert.deepEqual(b.anchors.slice(0,a.anchors.length),a.anchors,'Historical anchor prefix changed');
   assert.ok(b.pins.floor_position>=a.pins.floor_position,'Registry floor rollback');
   if(b.pins.floor_position===a.pins.floor_position)assert.equal(b.pins.floor_sha256,a.pins.floor_sha256,'Registry floor changed');
   for(const o of a.external_observations)assert.ok(b.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
  }
  assert.ok(snapshot.histories.some((h,i)=>h.records.length>s.previous.histories[i].records.length),'Checkpoint must advance evidence');
 }
 return {schema:'palaco.citadel.federation-checkpoint-succession/1',federation_id:policy.federation_id,position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,
 checkpoint_receipt_sha256:r.receipt_sha256,catalog_sha256:r.catalog_sha256,index_sha256:r.index_sha256,registers:snapshot.receipt.payload.registers,record_count:r.record_count,
 challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function advance(policy,s,snapshot,record){
 exact(record,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(record))<=MAX_BYTES,'Succession record byte budget');
 const p=prepare(policy,s,snapshot);assert.deepEqual(record.payload,p,'Succession payload mismatch');
 assert.ok(Array.isArray(record.signatures)&&record.signatures.length===2,'Two succession signatures required');
 for(let i=0;i<2;i++){
  const m=policy.checkpoint_witnesses[i],v=record.signatures[i];exact(v,['id','spki_sha256','signature']);assert.equal(v.id,m.id,'Wrong succession signer');assert.equal(v.spki_sha256,m.spki_sha256,'Succession key mismatch');
  assert.ok(typeof v.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(v.signature),'Invalid succession signature');const b=Buffer.from(v.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),v.signature);
  assert.ok(crypto.verify(null,messageFor(m,p),crypto.createPublicKey(m.public_key_pem),b),'Succession signature rejected');
 }
 return {...s,head:recordDigest(record),position:s.position+1,previous:snapshot,used:new Set([...s.used,p.challenge])};
}
function replay({policy,records,snapshots,pins,external_observations}){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);let s=state(policy);
 assert.equal(pins.genesis_sha256,s.genesis,'Genesis mismatch');assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent head and floor required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS&&Array.isArray(snapshots)&&snapshots.length===records.length,'Checkpoint history budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(let i=0;i<records.length;i++){s=advance(policy,s,snapshots[i],records[i]);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting succession observation');}
 return s;
}
function proposal({history,snapshot}){return prepare(history.policy,replay(history),snapshot);}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-federation-checkpoint-succession/1',position:s.position,head_sha256:s.head,unique_checkpoint_challenges:s.used.size,
 record_count:s.previous?.receipt.payload.record_count??0,succession_signatures_verified:2*s.position,checkpoint_signatures_verified:2*s.position,
 historical_prefix_verified:true,declared_catalog_continuity_verified:true,global_registry_completeness_verified:false,external_anchor_persistence_verified:false,
 independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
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
const name=i=>'federation-checkpoint-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('federation-checkpoint-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Checkpoint history budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected checkpoint record');const b=readExact(path.join(dir,n),MAX_BYTES),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact checkpoint encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid checkpoint lock');
 const r=verifyHistory({...trust,records:readRecords(dir)}),after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid checkpoint lock');
 return Object.freeze({...r,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.206 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.deepEqual(trust.policy,previous_trust.policy,'Federation policy changed');assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  assert.deepEqual(trust.snapshots.slice(0,old.length),previous_trust.snapshots,'Historical snapshot prefix changed');
  for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical succession observation omitted');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.federation-checkpoint-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover});
