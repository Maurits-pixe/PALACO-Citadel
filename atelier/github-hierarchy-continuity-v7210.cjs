'use strict';
// Bounded append-only hierarchical checkpoints. No recursive hierarchy or authority grant.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const H=require('./github-hierarchical-federation-v7209.cjs'),M=require('./github-federation-membership-v7208.cjs');
const DOMAIN='PALACO-CITADEL-HIERARCHY-CONTINUITY-V7210\0',MAX_RECORDS=16,MAX_BYTES=64*1024,LOCK='hierarchy-continuity-v7210.lock';
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain continuity record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected continuity fields');}
function recordDigest(r){return hash('record',r);}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'continuity\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function challenges(h){
 const s=new Set([...h.base.base.snapshots.map(x=>x.trust.challenge),h.base.challenge,h.base.snapshot.trust.challenge]);
 for(const r of h.records){s.add(r.payload.change.challenge);s.add(r.payload.checkpoint_challenge);}
 const latest=h.snapshots.at(-1)??h.base.snapshot;
 for(const reg of latest.histories)for(const e of reg.records)s.add(e.challenge);
 return s;
}
function state(base,external_base_receipt_sha256){
 const r=H.verifyHierarchy(base);assert.ok(hex(external_base_receipt_sha256)&&r.receipt_sha256===external_base_receipt_sha256,'Independent base receipt mismatch');
 const genesis=hash('genesis',{hierarchy_id:base.trust.hierarchy_id,receipt_sha256:r.receipt_sha256,catalog_sha256:r.catalog_sha256});
 return {genesis,head:genesis,position:0,previous:base,used:new Set([base.trust.challenge])};
}
function genesisFor(base,external_base_receipt_sha256){return state(base,external_base_receipt_sha256).genesis;}
function prepare(s,snapshot){
 assert.ok(s.position<MAX_RECORDS,'Hierarchy succession budget');
 exact(snapshot,['histories','witnesses','trust','receipt','external_receipt_sha256','external_observations']);
 const p=s.previous;
 assert.deepEqual(snapshot.witnesses,p.witnesses,'Hierarchy witnesses changed');
 for(const k of ['hierarchy_id','witness_roster_sha256','excluded_roles'])assert.deepEqual(snapshot.trust[k],p.trust[k],'Hierarchy policy changed');
 const r=H.verifyHierarchy(snapshot);
 assert.ok(!s.used.has(snapshot.trust.challenge),'Hierarchy challenge replay');
 assert.equal(snapshot.histories.length,p.histories.length,'Federation catalog size changed');
 let growth=false;
 for(let i=0;i<snapshot.histories.length;i++){
  const a=p.histories[i],b=snapshot.histories[i],x=p.trust.catalog[i],y=snapshot.trust.catalog[i];
  for(const k of ['world_id','federation_id','base_receipt_sha256'])assert.equal(y[k],x[k],'Historical world or federation identity changed');
  assert.equal(y.pins.genesis_sha256,x.pins.genesis_sha256,'Federation genesis changed');
  assert.deepEqual(b.base,a.base,'Historical federation base changed');
  assert.equal(b.external_base_receipt_sha256,a.external_base_receipt_sha256,'Federation base pin changed');
  assert.ok(b.records.length>=a.records.length,'Federation rollback');
  for(const k of ['records','snapshots','external_admissions'])assert.deepEqual(b[k].slice(0,a[k].length),a[k],'Historical federation prefix changed');
  assert.ok(b.pins.floor_position>=a.pins.floor_position,'Federation floor rollback');
  if(b.pins.floor_position===a.pins.floor_position)assert.equal(b.pins.floor_sha256,a.pins.floor_sha256,'Federation floor changed');
  for(const o of a.external_observations)assert.ok(b.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical federation observation omitted');
  for(const ch of challenges(b))assert.ok(!s.used.has(ch),'Member challenge overlaps historical hierarchy');
  growth||=b.records.length>a.records.length;
 }
 assert.ok(growth,'Hierarchy must advance evidence');
 return {schema:'palaco.citadel.hierarchy-continuity/1',hierarchy_id:p.trust.hierarchy_id,position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,
 previous_catalog_sha256:p.trust.catalog_sha256,next_catalog_sha256:r.catalog_sha256,hierarchy_receipt_sha256:r.receipt_sha256,index_sha256:r.index_sha256,
 members:snapshot.receipt.payload.members,record_count:r.record_count,registry_count:r.registry_count,challenge:snapshot.trust.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function advance(s,snapshot,record){
 exact(record,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(record))<=MAX_BYTES,'Continuity record byte budget');
 const p=prepare(s,snapshot);assert.deepEqual(record.payload,p,'Continuity payload mismatch');
 assert.ok(Array.isArray(record.signatures)&&record.signatures.length===2,'Two continuity signatures required');
 for(let i=0;i<2;i++){
  const w=s.previous.witnesses[i],v=record.signatures[i];exact(v,['id','spki_sha256','signature']);assert.equal(v.id,w.id,'Wrong continuity signer');assert.equal(v.spki_sha256,w.spki_sha256,'Continuity key mismatch');
  assert.ok(typeof v.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(v.signature),'Invalid continuity signature');const b=Buffer.from(v.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),v.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Continuity signature rejected');
 }
 return {...s,head:recordDigest(record),position:s.position+1,previous:snapshot,used:new Set([...s.used,p.challenge])};
}
function replay({base,external_base_receipt_sha256,records,snapshots,pins,external_observations}){
 let s=state(base,external_base_receipt_sha256);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Genesis mismatch');
 assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent head and floor required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS&&Array.isArray(snapshots)&&snapshots.length===records.length,'Hierarchy history budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(let i=0;i<records.length;i++){s=advance(s,snapshots[i],records[i]);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting continuity observation');}
 return s;
}
function proposal({history,snapshot}){return prepare(replay(history),snapshot);}
function verifyHistory(input){
 const s=replay(input),p=s.previous.receipt.payload;
 return Object.freeze({schema:'palaco.citadel.verified-hierarchy-continuity/1',position:s.position,head_sha256:s.head,federation_count:p.members.length,registry_count:p.registry_count,record_count:p.record_count,
 continuity_signatures_verified:2*s.position,hierarchy_signatures_verified:2*(s.position+1),historical_prefix_verified:true,declared_world_identity_continuity_verified:true,
 recursive_scale_verified:false,scale_load_test_verified:false,global_completeness_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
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
const name=i=>'hierarchy-continuity-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('hierarchy-continuity-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Checkpoint history budget');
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
  fs.writeFileSync(fd,'PALACO v7.210 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.deepEqual(trust.base,previous_trust.base,'Base evidence changed');assert.equal(trust.external_base_receipt_sha256,previous_trust.external_base_receipt_sha256,'Base receipt changed');assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  assert.deepEqual(trust.snapshots.slice(0,old.length),previous_trust.snapshots,'Historical snapshot prefix changed');
  for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical succession observation omitted');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.hierarchy-continuity-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover});
