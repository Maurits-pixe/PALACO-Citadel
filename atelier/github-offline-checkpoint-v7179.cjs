'use strict';
// Private quiescent POSIX storage. External anchors are never provisioned here.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {verifyBundle,MAX_BUNDLE}=require('./github-offline-migration-v7178.cjs');
const DOMAIN='PALACO-CITADEL-OFFLINE-CHECKPOINT-V7179\0',LOCK='offline-checkpoint-v7179.lock';
const MAX_ENTRIES=16,MAX_TOTAL=128*1024*1024,MAX_SEGMENT=90*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain checkpoint record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected fields');}
function rosterDigest(roster){
 assert.ok(Array.isArray(roster)&&roster.length===2,'Two checkpoint witnesses required');
 let last='';const pins=new Set();
 for(const w of roster){exact(w,['id','spki_sha256','public_key_pem']);assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(w.id)&&w.id>last&&hex(w.spki_sha256)&&!pins.has(w.spki_sha256),'Distinct ordered checkpoint witnesses required');last=w.id;pins.add(w.spki_sha256);
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=4096,'Public key budget');const k=crypto.createPublicKey(w.public_key_pem);
  assert.equal(k.asymmetricKeyType,'ed25519');assert.equal(sha(k.export({type:'spki',format:'der'})),w.spki_sha256,'Checkpoint SPKI mismatch');
  assert.equal(k.export({type:'spki',format:'pem'}),w.public_key_pem,'Noncanonical key');}
 return hash('roster',roster);
}
function genesisFor(storage_id,roster){assert.ok(typeof storage_id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(storage_id));return hash('genesis',{storage_id,roster_sha256:rosterDigest(roster)});}
function bundleBytes(s){assert.ok(typeof s==='string'&&s.length<=4*Math.ceil(MAX_BUNDLE/3),'Bundle budget');const b=Buffer.from(s,'base64');assert.ok(b.length>0&&b.length<=MAX_BUNDLE&&b.toString('base64')===s,'Noncanonical bundle bytes');return b;}
function payloadFor({position,previous_sha256,report,roster,replica_roster_sha256,challenge}){
 assert.ok(Number.isSafeInteger(position)&&position>=1&&position<=MAX_ENTRIES&&hex(previous_sha256)&&hex(replica_roster_sha256)&&hex(challenge),'Invalid checkpoint context');
 return {schema:'palaco.citadel.offline-successor-checkpoint/1',position,previous_sha256,storage_id:report.storage_id,
  bundle_sha256:report.bundle_sha256,ledger_sha256:report.ledger_sha256,ledger_head_sha256:report.head_sha256,ledger_sequence:report.sequence,
  ledger_floor_sequence:report.floor_sequence,ledger_floor_sha256:report.floor_sha256,replica_roster_sha256,challenge,
  checkpoint_roster_sha256:rosterDigest(roster),scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(p){return Buffer.from(DOMAIN+'checkpoint\0'+JSON.stringify(p));}
function entryDigest(e){return hash('entry',{payload:e.payload,signatures:e.signatures});}
function verifySignatures(p,signatures,roster){
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Two checkpoint signatures required');
 for(let i=0;i<2;i++){const s=signatures[i],w=roster[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id);assert.equal(s.spki_sha256,w.spki_sha256);
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');
  assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);assert.ok(crypto.verify(null,messageFor(p),crypto.createPublicKey(w.public_key_pem),b),'Checkpoint signature rejected');}
}
function separate(archive,trust,roster){
 const roles=[...archive.roster];
 for(let i=0;i<archive.evidence.archives.length;i++){
  const a=archive.evidence.archives[i],c=trust.external_archive_trust[i].context;
  roles.push(...a.witnesses,...c.checkpoints,...c.base.genesis.members,...c.base.governance);
  for(const e of c.base.entries)roles.push(...e.transition.payload.roster.members);
  const snapshot=JSON.parse(Buffer.from(a.snapshot_base64,'base64').toString('utf8'));
  for(const e of snapshot.entries)roles.push(...e.event.payload.transition.roster.members);
 }
 for(const w of roster)for(const m of roles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Checkpoint key overlaps historical role');
}
function verifyHistory({entries,external_bundle_trust,external_roster,pins,external_observations}){
 exact(pins,['storage_id','genesis_sha256','head_sha256','floor_position','floor_sha256','checkpoint_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256','checkpoint_roster_sha256'].every(k=>hex(pins[k])),'Independent anchors required');
 assert.equal(rosterDigest(external_roster),pins.checkpoint_roster_sha256,'Checkpoint roster anchor mismatch');
 let head=genesisFor(pins.storage_id,external_roster);assert.equal(head,pins.genesis_sha256,'Genesis anchor mismatch');
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES&&Array.isArray(external_bundle_trust)&&external_bundle_trust.length===entries.length,'History count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=1&&pins.floor_position<=entries.length,'Invalid checkpoint floor');
 const positions=new Map(),challenges=new Set();let prior=null,total=0;
 for(let i=0;i<entries.length;i++){
  const e=entries[i],t=external_bundle_trust[i];exact(e,['bundle_base64','payload','signatures']);
  total+=Buffer.byteLength(JSON.stringify(e));assert.ok(total<=MAX_TOTAL,'History byte budget');
  const bytes=bundleBytes(e.bundle_base64),r=verifyBundle({bytes,trust:t}),v=JSON.parse(bytes.toString('utf8'));
  assert.equal(r.storage_id,pins.storage_id,'Storage identity mismatch');separate(v,t,external_roster);
  assert.ok(!challenges.has(t.external_challenge),'Replica challenge replay');challenges.add(t.external_challenge);
  if(prior){
   assert.equal(r.sequence,prior.r.sequence+1,'Exactly one recovery append required');
   assert.equal(r.genesis_sha256,prior.r.genesis_sha256,'Ledger genesis changed');
   assert.equal(t.external_roster_sha256,prior.t.external_roster_sha256,'Replica roster changed');
   assert.ok(r.floor_sequence>=prior.r.floor_sequence,'Ledger floor regression');
   if(r.floor_sequence===prior.r.floor_sequence)assert.equal(r.floor_sha256,prior.r.floor_sha256,'Ledger floor changed');
   const old=Buffer.from(prior.v.evidence.ledger_base64,'base64'),next=Buffer.from(v.evidence.ledger_base64,'base64');
   assert.ok(next.length>old.length&&next.subarray(0,old.length).equals(old),'Ledger prefix altered');
   assert.deepEqual(v.evidence.archives.slice(0,prior.r.sequence),prior.v.evidence.archives,'Historical archive prefix altered');
   assert.deepEqual(t.external_archive_trust.slice(0,prior.r.sequence),prior.t.external_archive_trust,'Historical trust prefix altered');
  }
  const p=payloadFor({position:i+1,previous_sha256:head,report:r,roster:external_roster,replica_roster_sha256:t.external_roster_sha256,challenge:t.external_challenge});
  assert.deepEqual(e.payload,p,'Checkpoint payload mismatch');verifySignatures(p,e.signatures,external_roster);
  head=entryDigest(e);positions.set(i+1,head);prior={r,t,v};
 }
 assert.equal(head,pins.head_sha256,'Checkpoint head mismatch');assert.equal(positions.get(pins.floor_position),pins.floor_sha256,'Checkpoint floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','head_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&hex(o.head_sha256));assert.equal(positions.get(o.position),o.head_sha256,'Conflicting or future checkpoint observation');}
 return Object.freeze({schema:'palaco.citadel.verified-offline-checkpoint-history/1',storage_id:pins.storage_id,head_sha256:head,position:entries.length,
  ledger_sequence:prior.r.sequence,ledger_head_sha256:prior.r.head_sha256,checkpoint_signatures_verified:entries.length*2,
  original_replica_signatures_verified:entries.length*2,current_lock_state_verified:false,physical_custody_verified:false,external_anchor_persistence_verified:false,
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

const name=i=>'checkpoint-'+String(i).padStart(4,'0')+'.json';
function readSegments(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('checkpoint-')).sort();
 assert.ok(names.length<=MAX_ENTRIES,'Segment count budget');let total=0;
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected segment');
  const size=stat(path.join(dir,n));assert.ok(size&&size.size<=BigInt(MAX_TOTAL-total),'History byte budget');
  const b=readExact(path.join(dir,n),MAX_SEGMENT);total+=b.length;assert.ok(total<=MAX_TOTAL,'History byte budget');
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),e=JSON.parse(text);assert.equal(JSON.stringify(e),text,'Non-exact segment encoding');return e;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid checkpoint lock');
 const entries=readSegments(dir),report=verifyHistory({...trust,entries});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid checkpoint lock');
 return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,entry,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK);
 const fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.179 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readSegments(dir);
  if(old.length){
   assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,entries:old});
   for(const k of ['storage_id','genesis_sha256','checkpoint_roster_sha256'])assert.equal(trust.pins[k],previous_trust.pins[k],'History anchor changed');
   assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Checkpoint floor regression');
   if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Checkpoint floor changed');
   assert.deepEqual(trust.external_bundle_trust.slice(0,old.length),previous_trust.external_bundle_trust,'Bundle trust prefix altered');
   assert.deepEqual(trust.external_roster,previous_trust.external_roster,'Checkpoint roster changed');
  }else assert.equal(previous_trust,undefined,'Missing predecessor segments');
  const report=verifyHistory({...trust,entries:[...old,entry]});
  const raw=Buffer.from(JSON.stringify(entry));assert.ok(raw.length<=MAX_SEGMENT,'Segment byte budget');
  const temp=path.join(dir,'.checkpoint-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(old.length+1));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_SEGMENT),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readSegments(dir),[...old,entry],'Published history differs');success=true;
  return Object.freeze({...report,segment_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_ENTRIES,rosterDigest,genesisFor,payloadFor,messageFor,entryDigest,verifyHistory,append,recover};
