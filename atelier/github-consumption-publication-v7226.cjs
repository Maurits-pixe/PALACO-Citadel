'use strict';
// Portable publication evidence, not proof of independently operated infrastructure.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),D=require('./github-ticket-ledger-v7223.cjs'),F=require('./github-consumption-finality-v7225.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-CONSUMPTION-PUBLICATION-V7226\0',MAX_RECORDS=32,MAX_BYTES=2*1024*1024,MAX_TOTAL_BYTES=16*1024*1024,LOCK='consumption-publication-v7226.lock';
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const qhash=(k,o)=>sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0'+k+'\0'+JSON.stringify(o));
const digest=o=>sha(Buffer.from(JSON.stringify(o)));
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain publication record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected publication fields');}
function genesisFor(p){
 exact(p,['ticket_store_sha256','publication_store_sha256','ledger_genesis_sha256','witnesses']);
 for(const k of ['ticket_store_sha256','publication_store_sha256','ledger_genesis_sha256'])assert.ok(hex(p[k]),'Independent store anchor required');
 assert.notEqual(p.ticket_store_sha256,p.publication_store_sha256,'Publication store must be separate');
 return hash('genesis',{policy:p,roster_sha256:governanceDigest(p.witnesses)});
}
function sourceFor(policy,source){
 exact(source,['input','history','successor','claim','start']);
 const {input,history:h,successor:n,claim:c,start}=source,p=Q.verifyTicket(input),a=D.verifyHistory(h),b=D.verifyHistory(n);
 assert.equal(p.store_sha256,policy.ticket_store_sha256,'Ticket store mismatch');
 assert.equal(h.policy.store_sha256,p.store_sha256,'Checkpoint store mismatch');assert.equal(h.pins.genesis_sha256,policy.ledger_genesis_sha256,'Ledger genesis mismatch');
 assert.ok(a.position>0,'Signed issued checkpoint required');assert.deepEqual(n.policy,h.policy,'Checkpoint policy changed');
 assert.equal(n.records.length,h.records.length+1,'Exactly one consumption checkpoint required');assert.deepEqual(n.records.slice(0,-1),h.records,'Checkpoint prefix changed');
 assert.equal(n.pins.floor_position,n.records.length,'Consumption floor required');assert.equal(n.pins.floor_sha256,b.head_sha256,'Consumption floor mismatch');
 for(const o of h.external_observations)assert.ok(n.external_observations.some(x=>x.position===o.position&&x.record_sha256===o.record_sha256),'Historical observation omitted');
 const roles=[...input.history.policy.witnesses,input.observer,...input.time_witnesses],excluded=[...roles,...input.trust.excluded_roles,...h.policy.witnesses,...h.policy.excluded_roles];
 for(const w of policy.witnesses)for(const k of excluded)assert.ok(w.id!==k.id&&w.spki_sha256!==k.spki_sha256,'Publication witness role overlap');
 for(const w of h.policy.witnesses)for(const k of [...roles,...input.trust.excluded_roles])assert.ok(w.id!==k.id&&w.spki_sha256!==k.spki_sha256,'Checkpoint witness role overlap');
 for(const k of roles)assert.ok(h.policy.excluded_roles.some(w=>w.id===k.id&&w.spki_sha256===k.spki_sha256),'Ticket role missing from exclusions');
 exact(c,['schema','ticket_sha256','challenge','claimed_ms']);assert.equal(c.schema,'palaco.citadel.prospective-claim/1');assert.equal(c.ticket_sha256,input.external_ticket_sha256,'Claim ticket mismatch');assert.equal(c.challenge,p.challenge,'Claim challenge mismatch');
 assert.ok(Number.isSafeInteger(c.claimed_ms)&&c.claimed_ms>=p.opened_ms&&c.claimed_ms<=p.expires_ms,'Claim outside ticket window');
 const before=h.records.at(-1).payload.entries,after=n.records.at(-1).payload.entries;
 assert.equal(after.length,before.length,'Unexpected inventory growth');let found=false;
 for(let i=0;i<before.length;i++){const e=before[i],v=after[i];if(e.challenge===p.challenge){found=true;assert.ok(e.issued===digest(input.ticket)&&e.claimed===null&&e.captured===null&&e.closed===null,'Unconsumed issued checkpoint required');assert.deepEqual(v,{...e,claimed:digest(c)},'Claim checkpoint mismatch');}else assert.deepEqual(v,e,'Unrelated inventory changed');}
 assert.ok(found,'Ticket absent from checkpoint');
 if(start!==null){
  exact(start,['schema','challenge','checkpoint_head_sha256','claim_sha256','started_ms']);assert.equal(start.schema,'palaco.citadel.consumption-start/1');assert.equal(start.challenge,p.challenge,'Start challenge mismatch');assert.equal(start.checkpoint_head_sha256,b.head_sha256,'Start checkpoint mismatch');assert.equal(start.claim_sha256,qhash('claim',c),'Start claim mismatch');assert.ok(Number.isSafeInteger(start.started_ms)&&start.started_ms>=c.claimed_ms&&start.started_ms<=p.expires_ms,'Start outside ticket window');
 }
 return {challenge:p.challenge,ticket_sha256:input.external_ticket_sha256,consumption_head_sha256:b.head_sha256,claim_sha256:digest(c),start_sha256:start===null?null:digest(start),source_sha256:hash('source',{...source,start:null})};
}
function state(policy){const genesis=genesisFor(policy);return {genesis,head:genesis,position:0,entries:new Map(),used:new Set(),total:0};}
function prepare(policy,s,source,challenge){
 assert.ok(s.position<MAX_RECORDS,'Publication history budget');const v=sourceFor(policy,source),old=s.entries.get(v.challenge),kind=source.start===null?'CONSUMED':'STARTED';
 assert.ok(hex(challenge)&&challenge!==v.challenge&&!s.used.has(challenge)&&!s.entries.has(challenge)&&!s.used.has(v.challenge),'Publication challenge replay');
 if(kind==='CONSUMED')assert.ok(!old,'Consumption already published');else{assert.ok(old&&old.start_sha256===null,'Unstarted consumption required');for(const k of ['ticket_sha256','consumption_head_sha256','claim_sha256','source_sha256'])assert.equal(v[k],old[k],'Historical consumption changed');}
 return {schema:'palaco.citadel.consumption-publication/1',position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,publication_challenge:challenge,kind,...v,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(w,p){return Buffer.from(DOMAIN+'publication\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function recordDigest(r){return hash('record',r);}
function advance(policy,s,r){
 exact(r,['payload','source','signatures']);const bytes=Buffer.byteLength(JSON.stringify(r));assert.ok(bytes<=MAX_BYTES&&s.total+bytes<=MAX_TOTAL_BYTES,'Publication byte budget');
 const p=prepare(policy,s,r.source,r.payload.publication_challenge);assert.deepEqual(r.payload,p,'Publication payload mismatch');assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two publication signatures required');
 for(let i=0;i<2;i++){const w=policy.witnesses[i],v=r.signatures[i];exact(v,['id','spki_sha256','signature']);assert.equal(v.id,w.id);assert.equal(v.spki_sha256,w.spki_sha256);assert.ok(typeof v.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(v.signature),'Invalid publication signature');const b=Buffer.from(v.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),v.signature);assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Publication signature rejected');}
 const entries=new Map(s.entries);entries.set(p.challenge,{ticket_sha256:p.ticket_sha256,consumption_head_sha256:p.consumption_head_sha256,claim_sha256:p.claim_sha256,start_sha256:p.start_sha256,source_sha256:p.source_sha256});
 return {...s,entries,head:recordDigest(r),position:s.position+1,used:new Set([...s.used,p.publication_challenge]),total:s.total+bytes};
}
function replay({policy,records,pins,external_observations}){
 let s=state(policy);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Publication genesis mismatch');assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent publication anchors required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Publication history budget');assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(const r of records){s=advance(policy,s,r);heads.push(s.head);}assert.equal(s.head,pins.head_sha256,'Publication head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Publication floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting publication observation');}return s;
}
function proposal({history,source,challenge}){return prepare(history.policy,replay(history),source,challenge);}
function verifyHistory(h){const s=replay(h);return Object.freeze({schema:'palaco.citadel.verified-consumption-publication/1',position:s.position,head_sha256:s.head,consumed_count:s.entries.size,started_count:[...s.entries.values()].filter(e=>e.start_sha256!==null).length,publication_signatures_verified:2*s.position,source_checkpoint_replay_verified:true,independent_organization_verified:false,physical_capture_order_verified:false,global_single_use_verified:false,authorization:'DENY',release_approved:false});}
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

function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('consumption-publication-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Publication history budget');let total=0;
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected publication record');const b=readExact(path.join(dir,n),MAX_BYTES);total+=b.length;assert.ok(total<=MAX_TOTAL_BYTES,'Publication byte budget');const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact publication encoding');return r;});
}
const name=i=>'consumption-publication-'+String(i).padStart(4,'0')+'.json';
function storeFor(dest,policy){const d=directory(dest);assert.equal(Q.storeDigest(d),policy.publication_store_sha256,'Publication storage identity mismatch');return d;}
function recover({directory:dest,trust}){
 const dir=storeFor(dest,trust.policy),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid publication lock');
 const r=verifyHistory({...trust,records:readRecords(dir)}),after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid publication lock');return Object.freeze({...r,writer_lock_present:!!(before||after),lock_clearance_approved:false});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=storeFor(dest,trust.policy),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.226 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});assert.deepEqual(trust.policy,previous_trust.policy,'Publication policy changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.consumption-publication-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
function auditLocal({directory:dest,history}){
 const s=replay(history),dir=directory(dest);assert.equal(Q.storeDigest(dir),history.policy.ticket_store_sha256,'Ticket storage identity mismatch');
 const profile=readExact(path.join(dir,F.PROFILE),Q.MAX_BYTES),expected={schema:'palaco.citadel.protected-ticket-store/1',store_sha256:history.policy.ticket_store_sha256,genesis_sha256:history.policy.ledger_genesis_sha256,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 assert.deepEqual(profile,Buffer.from(JSON.stringify(expected)),'Protected profile mismatch');
 for(const [challenge,e] of s.entries){
  const issued=readExact(path.join(dir,'prospective-'+challenge+'.issued.json'),Q.MAX_BYTES),ticket=JSON.parse(issued.toString('utf8'));assert.equal(Q.ticketDigest(ticket),e.ticket_sha256,'Published ticket changed');
  const claim=readExact(path.join(dir,'prospective-'+challenge+'.claimed.json'),Q.MAX_BYTES);assert.equal(sha(claim),e.claim_sha256,'Published claim changed');
  if(e.start_sha256!==null)assert.equal(sha(readExact(path.join(dir,'ticket-finality-'+challenge+'.started.json'),Q.MAX_BYTES)),e.start_sha256,'Published start changed');
 }
 return Object.freeze({...verifyHistory(history),published_local_prefix_verified:true,atomic_inventory_verified:false,capture_gate_integrated:false,retry_authorized:false,cleanup_authorized:false});
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover,auditLocal});
