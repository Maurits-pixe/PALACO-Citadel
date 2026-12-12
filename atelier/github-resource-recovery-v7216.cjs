'use strict';
// Signed recovery inventory. No group termination, migration or authorization.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const CG=require('./github-cgroup-controls-v7215.cjs'),P=require('./github-cgroup-profile-v7215.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-RESOURCE-RECOVERY-V7216\0',MAX_RECORDS=128,MAX_BYTES=16384,MAX_SCAN=512,LOCK='resource-recovery-v7216.lock';
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),nameOk=x=>typeof x==='string'&&/^palaco-v7215-[a-f0-9]{32}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain recovery record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected recovery fields');}
function identity(o){exact(o,['dev','ino']);for(const k of ['dev','ino'])assert.ok(typeof o[k]==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(o[k]),'Invalid filesystem identity');return o;}
function fsIdentity(s){return {dev:String(s.dev),ino:String(s.ino)};}
function genesisFor(p){
 exact(p,['journal_id','boot_id','delegated_parent','parent_identity','runtime_policy_sha256','witnesses']);
 assert.ok(typeof p.journal_id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(p.journal_id),'Invalid journal identity');
 assert.ok(typeof p.boot_id==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(p.boot_id),'Invalid boot identity');
 assert.ok(typeof p.delegated_parent==='string'&&p.delegated_parent.length<=4096&&p.delegated_parent.startsWith('/sys/fs/cgroup/')&&path.resolve(p.delegated_parent)===p.delegated_parent,'Invalid delegated parent');
 identity(p.parent_identity);assert.equal(p.runtime_policy_sha256,P.runtimePolicyDigest(),'Recovery runtime policy mismatch');
 const roster=governanceDigest(p.witnesses);return hash('genesis',{policy:p,roster_sha256:roster});
}
function recordDigest(r){return hash('record',r);}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'recovery\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function state(policy){const genesis=genesisFor(policy);return {genesis,head:genesis,position:0,groups:new Map(),challenges:new Set()};}
function prepare(policy,s,event){
 assert.ok(s.position<MAX_RECORDS,'Recovery history budget');
 assert.ok(event&&['INTENT','BIND'].includes(event.kind),'Unknown recovery event');
 exact(event,event.kind==='INTENT'?['kind','group_name','challenge']:['kind','group_name','challenge','group_identity']);
 assert.ok(nameOk(event.group_name),'Invalid recovery group name');assert.ok(hex(event.challenge)&&!s.challenges.has(event.challenge),'Recovery challenge replay');
 const prior=s.groups.get(event.group_name);
 if(event.kind==='INTENT')assert.ok(!prior,'Group name already registered');
 else {assert.ok(prior&&prior.group_identity===null,'Unbound prior intent required');identity(event.group_identity);}
 return {schema:'palaco.citadel.resource-recovery-event/1',journal_id:policy.journal_id,genesis_sha256:s.genesis,position:s.position+1,previous_sha256:s.head,event,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function advance(policy,s,r){
 exact(r,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Recovery record byte budget');
 const p=prepare(policy,s,r.payload.event);assert.deepEqual(r.payload,p,'Recovery payload mismatch');
 assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two recovery signatures required');
 for(let i=0;i<2;i++){
  const w=policy.witnesses[i],v=r.signatures[i];exact(v,['id','spki_sha256','signature']);assert.equal(v.id,w.id,'Wrong recovery signer');assert.equal(v.spki_sha256,w.spki_sha256,'Recovery key mismatch');
  assert.ok(typeof v.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(v.signature),'Invalid recovery signature');const b=Buffer.from(v.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),v.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Recovery signature rejected');
 }
 const groups=new Map(s.groups),e=p.event;
 groups.set(e.group_name,{group_name:e.group_name,group_identity:e.kind==='BIND'?e.group_identity:null});
 return {...s,groups,head:recordDigest(r),position:s.position+1,challenges:new Set([...s.challenges,e.challenge])};
}
function replay({policy,records,pins,external_observations}){
 let s=state(policy);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Genesis mismatch');assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent anchors required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Recovery history budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(const r of records){s=advance(policy,s,r);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting recovery observation');}
 return s;
}
function proposal({history,event}){return prepare(history.policy,replay(history),event);}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-resource-recovery/1',position:s.position,head_sha256:s.head,registered_groups:s.groups.size,bound_groups:[...s.groups.values()].filter(g=>g.group_identity!==null).length,signatures_verified:2*s.position,
 historical_registration_verified:true,external_anchor_persistence_verified:false,physical_crash_proof_verified:false,cleanup_authorized:false,authorization:'DENY',release_approved:false});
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

const name=i=>'resource-recovery-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('resource-recovery-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Recovery history budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected recovery record');const b=readExact(path.join(dir,n),MAX_BYTES),text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact recovery encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid recovery lock');
 const r=verifyHistory({...trust,records:readRecords(dir)}),after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid recovery lock');
 return Object.freeze({...r,writer_lock_present:!!(before||after),lock_clearance_approved:false});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.216 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.deepEqual(trust.policy,previous_trust.policy,'Recovery policy changed');
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.resource-recovery-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
// Pure classification is not a trusted kernel measurement and never grants cleanup.
function classify(history,observations){
 const s=replay(history);assert.ok(Array.isArray(observations)&&observations.length<=MAX_SCAN,'Inventory budget');
 const seen=new Set(),results=[];
 for(const o of observations){
  exact(o,['group_name','group_identity','populated']);assert.ok(nameOk(o.group_name)&&!seen.has(o.group_name),'Invalid or duplicate inventory group');seen.add(o.group_name);identity(o.group_identity);
  assert.ok(o.populated===null||typeof o.populated==='boolean','Invalid population state');
  const g=s.groups.get(o.group_name);let status='UNKNOWN_GROUP';
  if(g){if(g.group_identity===null)status='UNBOUND_INTENT';else if(!assertionEqual(g.group_identity,o.group_identity))status='IDENTITY_CONFLICT';else status=o.populated===null?'BOUND_UNVERIFIED':o.populated?'BOUND_POPULATED':'BOUND_EMPTY';}
  results.push({group_name:o.group_name,status,cleanup_authorized:false});
 }
 for(const [k,g] of s.groups)if(!seen.has(k))results.push({group_name:k,status:g.group_identity===null?'INTENT_NOT_PRESENT':'BOUND_NOT_PRESENT',cleanup_authorized:false});
 return Object.freeze({entries:Object.freeze(results.sort((a,b)=>a.group_name.localeCompare(b.group_name)).map(Object.freeze)),authorization:'DENY',cleanup_authorized:false,kernel_inventory_verified:false});
}
function assertionEqual(a,b){return a.dev===b.dev&&a.ino===b.ino;}
function readSmall(file,max){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{const b=Buffer.alloc(max+1);let n=0;while(n<b.length){const k=fs.readSync(fd,b,n,b.length-n,null);if(!k)break;n+=k;}assert.ok(n<=max,'Kernel control byte budget');return new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(0,n)).trim();}finally{fs.closeSync(fd);}
}
function inspect({directory:dest,trust}){
 const dir=directory(dest),history={...trust,records:readRecords(dir)},s=replay(history),p=history.policy,parent=CG.checkParent(p.delegated_parent);
 const boot=readSmall('/proc/sys/kernel/random/boot_id',128);assert.equal(boot,p.boot_id,'Linux boot identity mismatch');
 const before=fs.lstatSync(parent,{bigint:true});assert.ok(before.isDirectory()&&assertionEqual(fsIdentity(before),p.parent_identity),'Delegated parent identity mismatch');
 const found=[],d=fs.opendirSync(parent);let count=0;
 try{for(let item;(item=d.readSync())!==null;){
  assert.ok(++count<=MAX_SCAN,'Kernel inventory scan budget');if(!nameOk(item.name))continue;
  const f=path.join(parent,item.name),a=fs.lstatSync(f,{bigint:true});assert.ok(a.isDirectory()&&!a.isSymbolicLink(),'Invalid candidate cgroup');
  const i=fsIdentity(a),g=s.groups.get(item.name);let populated=null;
  if(g&&g.group_identity&&assertionEqual(g.group_identity,i)){
   const lines=readSmall(path.join(f,'cgroup.events'),4096).split('\n').filter(l=>/^populated [01]$/.test(l));assert.equal(lines.length,1,'Missing or ambiguous populated state');populated=lines[0]==='populated 1';
  }
  const b=fs.lstatSync(f,{bigint:true});assert.ok(assertionEqual(i,fsIdentity(b)),'Cgroup identity changed during inspection');
  found.push({group_name:item.name,group_identity:i,populated});
 }}finally{d.closeSync();}
 const after=fs.lstatSync(parent,{bigint:true});assert.ok(assertionEqual(fsIdentity(before),fsIdentity(after)),'Parent changed during inspection');
 assert.equal(readSmall('/proc/sys/kernel/random/boot_id',128),boot,'Boot changed during inspection');
 const r=classify(history,found);return Object.freeze({...r,kernel_inventory_verified:true,atomic_inventory_verified:false,live_owner_verified:false,writer_lock_present:!!stat(path.join(dir,LOCK)),lock_clearance_approved:false});
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,MAX_SCAN,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover,classify,inspect});
