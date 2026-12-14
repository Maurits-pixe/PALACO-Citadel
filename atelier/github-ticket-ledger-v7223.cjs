'use strict';
// Independent byte-inventory checkpoint chain, not a replacement for ticket signature verification.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-TICKET-LEDGER-V7223\0',MAX_RECORDS=32,MAX_TICKETS=64,MAX_SCAN=512,MAX_TOTAL_BYTES=16*1024*1024;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const stages=['issued','claimed','captured','closed'];
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain ticket ledger record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected ticket ledger fields');}
function genesisFor(p){
 exact(p,['store_sha256','witnesses','excluded_roles']);assert.ok(hex(p.store_sha256),'Store pin required');const roster=governanceDigest(p.witnesses);
 assert.ok(Array.isArray(p.excluded_roles)&&p.excluded_roles.length<=256,'Excluded role budget');const ids=new Set(),keys=new Set();
 for(const x of p.excluded_roles){exact(x,['id','spki_sha256']);assert.ok(typeof x.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(x.id)&&hex(x.spki_sha256)&&!ids.has(x.id)&&!keys.has(x.spki_sha256),'Invalid excluded role');ids.add(x.id);keys.add(x.spki_sha256);}
 for(const w of p.witnesses)assert.ok(!ids.has(w.id)&&!keys.has(w.spki_sha256),'Checkpoint witness overlaps excluded role');
 return hash('genesis',{policy:p,roster_sha256:roster});
}
function entriesValid(entries){
 assert.ok(Array.isArray(entries)&&entries.length<=MAX_TICKETS,'Ticket inventory budget');let last='';
 for(const e of entries){exact(e,['challenge',...stages]);assert.ok(hex(e.challenge)&&e.challenge>last,'Ticket order or duplicate');last=e.challenge;
  assert.ok(hex(e.issued),'Issued digest required');let missing=false;for(const k of stages){if(e[k]===null)missing=true;else assert.ok(!missing&&hex(e[k]),'Invalid ticket stage prefix');}}
}
function recordDigest(r){return hash('record',r);}
function messageFor(w,p){return Buffer.from(DOMAIN+'checkpoint\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function state(p){const g=genesisFor(p);return {genesis:g,head:g,position:0,entries:[],used:new Set()};}
function prepare(policy,s,entries,challenge){
 assert.ok(s.position<MAX_RECORDS,'Checkpoint history budget');entriesValid(entries);
 assert.ok(hex(challenge)&&!s.used.has(challenge),'Checkpoint challenge replay');
 for(const e of entries)assert.ok(e.challenge!==challenge&&!s.used.has(e.challenge),'Ticket overlaps checkpoint challenge');
 const map=new Map(entries.map(e=>[e.challenge,e]));let growth=entries.length>s.entries.length;
 for(const old of s.entries){const next=map.get(old.challenge);assert.ok(next,'Historical ticket missing');for(const k of stages){if(old[k]!==null)assert.equal(next[k],old[k],'Historical ticket stage changed or missing');else if(next[k]!==null)growth=true;}}
 assert.ok(growth,'No new ticket stage');
 return {schema:'palaco.citadel.ticket-ledger-checkpoint/1',store_sha256:policy.store_sha256,genesis_sha256:s.genesis,position:s.position+1,previous_sha256:s.head,challenge,
 entries,inventory_sha256:hash('inventory',entries),ticket_count:entries.length,consumed_count:entries.filter(e=>e.claimed!==null).length,closed_count:entries.filter(e=>e.closed!==null).length,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function advance(p,s,r){
 exact(r,['payload','signatures']);const payload=prepare(p,s,r.payload.entries,r.payload.challenge);assert.deepEqual(r.payload,payload,'Checkpoint payload mismatch');
 assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two checkpoint signatures required');
 for(let i=0;i<2;i++){const w=p.witnesses[i],v=r.signatures[i];exact(v,['id','spki_sha256','signature']);assert.equal(v.id,w.id,'Checkpoint signer mismatch');assert.equal(v.spki_sha256,w.spki_sha256,'Checkpoint key mismatch');assert.ok(typeof v.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(v.signature),'Invalid checkpoint signature');const b=Buffer.from(v.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),v.signature);assert.ok(crypto.verify(null,messageFor(w,payload),crypto.createPublicKey(w.public_key_pem),b),'Checkpoint signature rejected');}
 return {...s,head:recordDigest(r),position:s.position+1,entries:payload.entries,used:new Set([...s.used,payload.challenge])};
}
function replay({policy,records,pins,external_observations}){
 let s=state(policy);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Genesis mismatch');assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent anchors required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Checkpoint history budget');assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(const r of records){s=advance(policy,s,r);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting checkpoint observation');}
 return s;
}
function proposal({history,entries,challenge}){return prepare(history.policy,replay(history),entries,challenge);}
function verifyHistory(h){const s=replay(h);return Object.freeze({schema:'palaco.citadel.verified-ticket-ledger/1',position:s.position,head_sha256:s.head,inventory_sha256:hash('inventory',s.entries),ticket_count:s.entries.length,consumed_count:s.entries.filter(e=>e.claimed!==null).length,closed_count:s.entries.filter(e=>e.closed!==null).length,signatures_verified:2*s.position,historical_stage_continuity_verified:true,ticket_signatures_verified:false,closure_semantics_verified:false,external_anchor_persistence_verified:false,global_single_use_verified:false,authorization:'DENY',release_approved:false});}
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




function sample(dir,store){
 const groups=new Map(),d=fs.opendirSync(dir);let count=0,total=0;
 try{for(let item;(item=d.readSync())!==null;){
  assert.ok(++count<=MAX_SCAN,'Directory scan budget');const n=item.name;
  if(n.startsWith('.prospective-'))throw Error('Pending ticket publication');
  if(!n.startsWith('prospective-'))continue;
  const m=/^prospective-([a-f0-9]{64})\.(issued|claimed|captured|closed)\.json$/.exec(n);assert.ok(m,'Unexpected ticket filename');
  const [,challenge,kind]=m,raw=readExact(path.join(dir,n),Q.MAX_BYTES);total+=raw.length;assert.ok(total<=MAX_TOTAL_BYTES,'Aggregate ticket byte budget');
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),value=JSON.parse(text);assert.equal(JSON.stringify(value),text,'Non-exact ticket encoding');
  if(!groups.has(challenge))groups.set(challenge,{challenge,issued:null,claimed:null,captured:null,closed:null});
  const e=groups.get(challenge);assert.equal(e[kind],null,'Duplicate stage');e[kind]=sha(raw);
  if(kind==='issued'){assert.equal(value.payload?.challenge,challenge,'Ticket filename mismatch');assert.equal(value.payload?.store_sha256,store,'Ticket store mismatch');}
  else if(kind==='claimed')assert.equal(value.challenge,challenge,'Claim filename mismatch');
  else if(kind==='closed')assert.equal(value.payload?.challenge,challenge,'Closure filename mismatch');
  assert.ok(groups.size<=MAX_TICKETS,'Ticket inventory budget');
 }}finally{d.closeSync();}
 const entries=[...groups.values()].sort((a,b)=>a.challenge<b.challenge?-1:1);entriesValid(entries);return entries;
}
function scanStore({directory:dest,store_sha256}){
 const dir=directory(dest);assert.ok(hex(store_sha256)&&Q.storeDigest(dir)===store_sha256,'Ticket store identity mismatch');
 const a=sample(dir,store_sha256),b=sample(dir,store_sha256);assert.deepEqual(a,b,'Repeated ticket inventory mismatch');assert.equal(Q.storeDigest(dir),store_sha256,'Ticket store identity changed');return a;
}
function audit({directory:dest,history}){
 const s=replay(history),entries=scanStore({directory:dest,store_sha256:history.policy.store_sha256});
 assert.deepEqual(entries,s.entries,'Live ticket inventory differs from external checkpoint');
 return Object.freeze({...verifyHistory(history),local_checkpoint_match_verified:true,atomic_inventory_verified:false,capture_gate_integrated:false,retry_authorized:false,cleanup_authorized:false});
}
module.exports=Object.freeze({MAX_RECORDS,MAX_TICKETS,MAX_TOTAL_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,scanStore,audit});
