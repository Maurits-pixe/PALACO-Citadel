'use strict';
// Prospective federation membership and evidence growth; bounded, review-only.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const A=require('./github-federation-admission-v7207.cjs'),C=require('./github-cross-registry-checkpoint-v7205.cjs'),R=require('./github-durable-differential-witness-v7204.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-MEMBERSHIP-V7208\0',MAX_RECORDS=16,MAX_BYTES=64*1024,LOCK='federation-membership-v7208.lock';
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain membership record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected membership fields');}
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Incoming witness overlaps historical role');}
function state(base,external_base_receipt_sha256){
 const r=A.verifyAdmission(base);
 assert.ok(hex(external_base_receipt_sha256)&&r.receipt_sha256===external_base_receipt_sha256,'Independent base receipt mismatch');
 const previous=base.snapshot,policy=base.base.policy;
 const genesis=hash('genesis',{federation_id:policy.federation_id,base_receipt_sha256:r.receipt_sha256,base_head_sha256:r.base_head_sha256,catalog_sha256:previous.trust.catalog_sha256});
 const used=new Set([...base.base.snapshots.map(s=>s.trust.challenge),base.challenge,previous.trust.challenge]);
 for(const h of previous.histories)for(const e of h.records)used.add(e.challenge);
 return {genesis,head:genesis,position:0,previous,policy,used,admissions:new Set([base.admission.id]),newAdmissions:0,signatures:0};
}
function genesisFor(base,external_base_receipt_sha256){return state(base,external_base_receipt_sha256).genesis;}
function recordDigest(r){return hash('record',r);}
function messageFor(role,w,p){assert.ok(['checkpoint','incoming'].includes(role),'Invalid membership role');exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+role+'\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function prepare(s,snapshot,change,externalAdmission){
 assert.ok(s.position<MAX_RECORDS,'Membership history budget');
 assert.ok(change&&['ADMIT','ADVANCE'].includes(change.kind),'Unknown membership transition');
 exact(change,change.kind==='ADMIT'?['kind','challenge','admission']:['kind','challenge']);
 assert.ok(hex(change.challenge)&&!s.used.has(change.challenge),'Membership challenge replay');
 assert.deepEqual(snapshot.checkpoint_witnesses,s.policy.checkpoint_witnesses,'Checkpoint roster changed');
 assert.deepEqual(snapshot.trust.excluded_roles,s.policy.excluded_roles,'Exclusion policy changed');
 const r=C.verifyCheckpoint(snapshot),challenge=snapshot.trust.challenge;
 assert.ok(!s.used.has(challenge)&&challenge!==change.challenge,'Checkpoint challenge replay');
 const a=s.previous.trust.catalog,b=snapshot.trust.catalog,oldIds=new Set(a.map(c=>c.policy.registry_id));
 const incoming=b.filter(c=>!oldIds.has(c.policy.registry_id));
 let admitted=null;
 if(change.kind==='ADMIT'){
  assert.equal(b.length,a.length+1,'Exactly one new registry required');assert.equal(incoming.length,1,'Registry replacement or omission');
  admitted=incoming[0];const e=change.admission;
  exact(e,['id','registry_id','evidence_sha256']);assert.ok(typeof e.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(e.id)&&hex(e.evidence_sha256)&&!s.admissions.has(e.id),'Invalid or replayed admission identity');
  assert.equal(e.registry_id,admitted.policy.registry_id,'Admission registry identity mismatch');assert.deepEqual(externalAdmission,e,'Independent admission anchor mismatch');
  const h=snapshot.histories[b.indexOf(admitted)],g=R.genesisFor(admitted.policy);
  assert.deepEqual(h.records,[],'Incoming register must be empty');assert.deepEqual(h.anchors,[]);assert.deepEqual(h.external_observations,[]);
  assert.deepEqual(h.pins,{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},'Incoming genesis mismatch');
  separate(admitted.witnesses,[...s.policy.checkpoint_witnesses,...s.policy.excluded_roles,...a.flatMap(c=>[...c.witnesses,...c.policy.excluded_roles])]);
 }else{assert.equal(externalAdmission,null,'Unexpected admission anchor');assert.equal(b.length,a.length,'Catalog size changed');assert.equal(incoming.length,0,'Unexpected registry identity');}
 let growth=false;
 for(let j=0;j<a.length;j++){
  const i=b.findIndex(c=>c.policy.registry_id===a[j].policy.registry_id);assert.ok(i>=0,'Historical registry omitted');
  assert.deepEqual(b[i].policy,a[j].policy,'Historical registry policy changed');assert.deepEqual(b[i].witnesses,a[j].witnesses,'Historical witness roster changed');
  const prev=s.previous.histories[j],next=snapshot.histories[i];
  if(admitted){assert.deepEqual(b[i],a[j],'Admission changed historical catalog');assert.deepEqual(next,prev,'Admission changed historical evidence');}
  else{
   assert.ok(next.records.length>=prev.records.length,'Registry rollback');assert.deepEqual(next.records.slice(0,prev.records.length),prev.records,'Historical record prefix changed');
   assert.deepEqual(next.anchors.slice(0,prev.anchors.length),prev.anchors,'Historical anchor prefix changed');
   assert.ok(next.pins.floor_position>=prev.pins.floor_position,'Registry floor rollback');
   if(next.pins.floor_position===prev.pins.floor_position)assert.equal(next.pins.floor_sha256,prev.pins.floor_sha256,'Registry floor changed');
   for(const o of prev.external_observations)assert.ok(next.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
   for(const e of next.records.slice(prev.records.length))assert.ok(!s.used.has(e.challenge)&&e.challenge!==change.challenge,'Source challenge replay');
   growth||=next.records.length>prev.records.length;
  }
 }
 if(!admitted)assert.ok(growth,'Checkpoint must advance evidence');
 for(const h of snapshot.histories)for(const e of h.records)assert.notEqual(e.challenge,change.challenge,'Membership challenge overlaps source');
 const payload={schema:'palaco.citadel.federation-membership/1',federation_id:s.policy.federation_id,position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,
 previous_catalog_sha256:s.previous.trust.catalog_sha256,next_catalog_sha256:r.catalog_sha256,checkpoint_receipt_sha256:r.receipt_sha256,index_sha256:r.index_sha256,
 registers:snapshot.receipt.payload.registers,record_count:r.record_count,change,checkpoint_challenge:challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 assert.ok(Buffer.byteLength(JSON.stringify(payload))<=MAX_BYTES,'Membership payload budget');return {payload,admitted};
}
function pair(keys,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2,'Two membership signatures required');
 for(let i=0;i<2;i++){const m=keys[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong membership signer');assert.equal(s.spki_sha256,m.spki_sha256,'Membership key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid membership signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,m,p),crypto.createPublicKey(m.public_key_pem),b),'Membership signature rejected');}
}
function advance(s,snapshot,record,anchor){
 exact(record,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(record))<=MAX_BYTES,'Membership record byte budget');
 const {payload:p,admitted}=prepare(s,snapshot,record.payload.change,anchor);assert.deepEqual(record.payload,p,'Membership payload mismatch');
 exact(record.signatures,admitted?['checkpoint','incoming']:['checkpoint']);pair(s.policy.checkpoint_witnesses,'checkpoint',p,record.signatures.checkpoint);
 if(admitted)pair(admitted.witnesses,'incoming',p,record.signatures.incoming);
 const used=new Set([...s.used,p.change.challenge,p.checkpoint_challenge]);for(const h of snapshot.histories)for(const e of h.records)used.add(e.challenge);
 return {...s,head:recordDigest(record),position:s.position+1,previous:snapshot,used,admissions:new Set([...s.admissions,...(admitted?[p.change.admission.id]:[])]),newAdmissions:s.newAdmissions+(admitted?1:0),signatures:s.signatures+(admitted?4:2)};
}
function replay({base,external_base_receipt_sha256,records,snapshots,external_admissions,pins,external_observations}){
 let s=state(base,external_base_receipt_sha256);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Genesis mismatch');
 assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent head and floor required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS&&Array.isArray(snapshots)&&snapshots.length===records.length&&Array.isArray(external_admissions)&&external_admissions.length===records.length,'Membership history budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(let i=0;i<records.length;i++){s=advance(s,snapshots[i],records[i],external_admissions[i]);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting membership observation');}
 return s;
}
function proposal({history,snapshot,change,external_admission}){return prepare(replay(history),snapshot,change,external_admission).payload;}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-federation-membership/1',position:s.position,head_sha256:s.head,registry_count:s.previous.histories.length,record_count:s.previous.receipt.payload.record_count,
 new_admissions:s.newAdmissions,membership_signatures_verified:s.signatures,checkpoint_signatures_verified:2*s.position,historical_prefix_verified:true,membership_removal_approved:false,
 global_registry_completeness_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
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
const name=i=>'federation-membership-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('federation-membership-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Checkpoint history budget');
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
  fs.writeFileSync(fd,'PALACO v7.208 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.deepEqual(trust.base,previous_trust.base,'Base evidence changed');assert.equal(trust.external_base_receipt_sha256,previous_trust.external_base_receipt_sha256,'Base receipt changed');assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  assert.deepEqual(trust.snapshots.slice(0,old.length),previous_trust.snapshots,'Historical snapshot prefix changed');
  for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical succession observation omitted');
  assert.deepEqual(trust.external_admissions.slice(0,old.length),previous_trust.external_admissions,'Admission anchor prefix changed');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.federation-membership-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover});
