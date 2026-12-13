'use strict';
// Historical custody continuity. Observations are supplied evidence, never authority.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const C=require('./github-resource-custody-v7218.cjs');
const DOMAIN='PALACO-CITADEL-CUSTODY-CONTINUITY-V7219\0',MAX_RECORDS=32,MAX_BYTES=64*1024,LOCK='custody-continuity-v7219.lock';
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain custody continuity record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected continuity fields');}
function recordDigest(r){return hash('record',r);}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'succession\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function conflicts(snapshot){
 const {history,inventory}=snapshot,events=new Map(),groups=new Map(inventory.groups.map(g=>[g.group_name,g])),receipts=new Map(inventory.creation_receipts.map(r=>[r.group_name,r]));
 for(const r of history.records){const e=r.payload.event;if(e.kind==='INTENT')events.set(e.group_name,null);else events.set(e.group_name,e.group_identity);}
 const equal=(a,b)=>a.dev===b.dev&&a.ino===b.ino,out=[];
 function add(group_name,kind){out.push({group_name,kind});}
 for(const n of [...new Set([...events.keys(),...groups.keys(),...receipts.keys()])].sort()){
  const b=events.get(n),g=groups.get(n),r=receipts.get(n);
  if(!events.has(n))add(n,'UNREGISTERED_EVIDENCE');
  if(b&&!r)add(n,'BOUND_RECEIPT_MISSING');
  if(b&&r&&!equal(b,r.receipt.group_identity))add(n,'BINDING_RECEIPT_CONFLICT');
  if(g&&r&&!equal(g.group_identity,r.receipt.group_identity))add(n,'LIVE_IDENTITY_CONFLICT');
  if(g&&events.has(n)&&!r)add(n,'CREATION_UNPROVEN');
  if(g&&g.populated!==false)add(n,'POPULATION_REVIEW_REQUIRED');
  if(!g&&(b||r))add(n,'REGISTERED_CREATION_NOT_PRESENT');
 }
 if(inventory.lifecycle_lock_present)add(null,'LIFECYCLE_LOCK_PRESENT');
 if(inventory.journal_lock_present)add(null,'JOURNAL_LOCK_PRESENT');
 return out;
}
function state(base,external_base_receipt_sha256){
 const r=C.verifyCustody(base);
 assert.ok(hex(external_base_receipt_sha256)&&r.receipt_sha256===external_base_receipt_sha256,'Independent base receipt mismatch');
 const genesis=hash('genesis',{journal_id:base.history.policy.journal_id,base_receipt_sha256:r.receipt_sha256,roster_sha256:base.trust.witness_roster_sha256});
 const evidence=conflicts(base).map(c=>({position:0,inventory_sha256:r.inventory_sha256,...c}));
 return {genesis,head:genesis,position:0,previous:base,used:new Set([base.trust.challenge]),conflicts:evidence};
}
function genesisFor(base,external_base_receipt_sha256){return state(base,external_base_receipt_sha256).genesis;}
function prepare(s,snapshot){
 assert.ok(s.position<MAX_RECORDS,'Custody succession budget');
 exact(snapshot,['history','inventory','witnesses','trust','receipt','external_receipt_sha256','external_observations']);
 const r=C.verifyCustody(snapshot),a=s.previous,b=snapshot,old=a.history,next=b.history;
 assert.deepEqual(b.witnesses,a.witnesses,'Custody witnesses changed');
 assert.deepEqual(b.trust.excluded_roles,a.trust.excluded_roles,'Custody exclusions changed');
 assert.deepEqual(next.policy,old.policy,'Recovery journal policy changed');
 assert.ok(next.records.length>=old.records.length,'Journal rollback');
 assert.deepEqual(next.records.slice(0,old.records.length),old.records,'Journal prefix changed');
 assert.equal(next.pins.genesis_sha256,old.pins.genesis_sha256,'Journal genesis changed');
 assert.ok(next.pins.floor_position>=old.pins.floor_position,'Journal floor rollback');
 if(next.pins.floor_position===old.pins.floor_position)assert.equal(next.pins.floor_sha256,old.pins.floor_sha256,'Journal floor changed');
 for(const o of old.external_observations)assert.ok(next.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical journal observation omitted');
 assert.ok(!s.used.has(b.trust.challenge),'Custody challenge replay');
 for(const e of next.records)assert.ok(!s.used.has(e.payload.event.challenge),'Journal challenge overlaps historical custody');
 assert.ok(next.records.length>old.records.length||r.inventory_sha256!==a.trust.inventory_sha256,'No new custody evidence');
 const additions=conflicts(b).map(c=>({position:s.position+1,inventory_sha256:r.inventory_sha256,...c})),all=[...s.conflicts,...additions];
 const payload={schema:'palaco.citadel.custody-continuity/1',journal_id:next.policy.journal_id,position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,
 previous_custody_receipt_sha256:a.external_receipt_sha256,custody_receipt_sha256:r.receipt_sha256,journal_head_sha256:r.journal_head_sha256,journal_position:next.records.length,
 inventory_sha256:r.inventory_sha256,entries_sha256:r.entries_sha256,challenge:b.trust.challenge,conflict_additions_sha256:hash('conflicts',additions),historical_conflicts_sha256:hash('conflicts',all),historical_conflict_count:all.length,
 scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 return {payload,all};
}
function advance(s,snapshot,record){
 exact(record,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(record))<=MAX_BYTES,'Continuity record byte budget');
 const {payload:p,all}=prepare(s,snapshot);assert.deepEqual(record.payload,p,'Continuity payload mismatch');
 assert.ok(Array.isArray(record.signatures)&&record.signatures.length===2,'Two continuity signatures required');
 for(let i=0;i<2;i++){
  const w=s.previous.witnesses[i],v=record.signatures[i];exact(v,['id','spki_sha256','signature']);assert.equal(v.id,w.id,'Wrong continuity signer');assert.equal(v.spki_sha256,w.spki_sha256,'Continuity key mismatch');
  assert.ok(typeof v.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(v.signature),'Invalid continuity signature');const b=Buffer.from(v.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),v.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Continuity signature rejected');
 }
 return {...s,head:recordDigest(record),position:s.position+1,previous:snapshot,used:new Set([...s.used,p.challenge]),conflicts:all};
}
function replay({base,external_base_receipt_sha256,records,snapshots,pins,external_observations}){
 let s=state(base,external_base_receipt_sha256);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Genesis mismatch');
 assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent head and floor required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS&&Array.isArray(snapshots)&&snapshots.length===records.length,'Custody history budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(let i=0;i<records.length;i++){s=advance(s,snapshots[i],records[i]);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting continuity observation');}
 return s;
}
function proposal({history,snapshot}){return prepare(replay(history),snapshot).payload;}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-custody-continuity/1',position:s.position,head_sha256:s.head,journal_head_sha256:s.previous.history.pins.head_sha256,
 continuity_signatures_verified:2*s.position,custody_signatures_verified:2*(s.position+1),historical_conflict_count:s.conflicts.length,historical_conflicts_sha256:hash('conflicts',s.conflicts),
 historical_conflicts_preserved:true,journal_prefix_verified:true,challenge_reuse_checked:true,live_kernel_inventory_verified:false,owner_liveness_verified:false,challenge_freshness_verified:false,external_anchor_persistence_verified:false,
 cleanup_authorized:false,lock_clearance_approved:false,worker_execution_authorized:false,authorization:'DENY',release_approved:false});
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
const name=i=>'custody-continuity-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('custody-continuity-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Checkpoint history budget');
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
  fs.writeFileSync(fd,'PALACO v7.219 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.deepEqual(trust.base,previous_trust.base,'Base evidence changed');assert.equal(trust.external_base_receipt_sha256,previous_trust.external_base_receipt_sha256,'Base receipt changed');assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  assert.deepEqual(trust.snapshots.slice(0,old.length),previous_trust.snapshots,'Historical snapshot prefix changed');
  for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical succession observation omitted');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.custody-continuity-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover});
