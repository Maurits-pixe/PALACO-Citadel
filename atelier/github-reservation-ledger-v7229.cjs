'use strict';
// A third-store historical reservation commitment. No capture authority is granted.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),J=require('./github-consumption-publication-v7226.cjs'),V=require('./github-publication-continuity-v7227.cjs'),S=require('./github-start-reservation-v7228.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-RESERVATION-LEDGER-V7229\0',LOCK='reservation-ledger-v7229.lock',MAX_RECORDS=32,MAX_BYTES=16*1024*1024,MAX_TOTAL_BYTES=32*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(k,o)=>sha(DOMAIN+k+'\0'+JSON.stringify(o)),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain reservation ledger record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected reservation ledger fields');}
function genesisFor(p){
 exact(p,['ticket_store_sha256','publication_store_sha256','reservation_store_sha256','publication_genesis_sha256','witnesses']);
 for(const k of ['ticket_store_sha256','publication_store_sha256','reservation_store_sha256','publication_genesis_sha256'])assert.ok(hex(p[k]),'Independent reservation anchor required');
 assert.equal(new Set([p.ticket_store_sha256,p.publication_store_sha256,p.reservation_store_sha256]).size,3,'Three distinct stores required');
 return hash('genesis',{policy:p,roster_sha256:governanceDigest(p.witnesses)});
}
function extend(old,next){
 assert.deepEqual(next.policy,old.policy,'Publication policy changed');
 assert.ok(next.records.length>=old.records.length,'Publication rollback');
 assert.deepEqual(next.records.slice(0,old.records.length),old.records,'Publication fork');
 assert.ok(next.pins.floor_position>=old.pins.floor_position,'Publication floor rollback');
 for(const o of old.external_observations)assert.ok(next.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Publication observation omitted');
}
function pair(role,witnesses,p,signatures,message){
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Two '+role+' signatures required');
 for(let i=0;i<2;i++){const w=witnesses[i],s=signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Signer mismatch');assert.equal(s.spki_sha256,w.spki_sha256,'Key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);assert.ok(crypto.verify(null,message(w,p),crypto.createPublicKey(w.public_key_pem),b),role+' signature rejected');}
}
function sourceFor(policy,source){
 exact(source,['publication','reservation','external_reservation_sha256']);
 const h=source.publication,r=source.reservation,v=V.verifyContinuity(h);
 assert.equal(h.policy.ticket_store_sha256,policy.ticket_store_sha256,'Ticket store mismatch');
 assert.equal(h.policy.publication_store_sha256,policy.publication_store_sha256,'Publication store mismatch');
 assert.equal(h.pins.genesis_sha256,policy.publication_genesis_sha256,'Publication genesis mismatch');
 assert.ok(v.report.position>0&&h.pins.floor_position===h.records.length&&h.pins.floor_sha256===v.report.head_sha256,'Terminal publication floor required');
 exact(r,['payload','signatures']);const p=r.payload;
 assert.ok(hex(p.challenge),'Invalid ticket challenge');const consumed=v.consumed.get(p.challenge);assert.ok(consumed,'Consumption publication missing');
 assert.ok(!h.records.some(x=>x.payload.kind==='STARTED'&&x.payload.challenge===p.challenge),'Historically started reservation');
 const s=consumed.source,t=Q.verifyTicket(s.input);
 assert.deepEqual(v.latest,s.successor,'Reservation requires latest consumption checkpoint');
 assert.ok(Number.isSafeInteger(p.reserved_ms)&&p.reserved_ms>=s.claim.claimed_ms&&p.reserved_ms>=t.opened_ms&&p.reserved_ms<=t.expires_ms,'Reservation time mismatch');
 assert.ok(Number.isSafeInteger(p.expires_ms)&&p.expires_ms>p.reserved_ms&&p.expires_ms<=t.expires_ms,'Reservation window invalid');
 const expected={schema:'palaco.citadel.prospective-start-reservation/1',ticket_store_sha256:t.store_sha256,publication_store_sha256:h.policy.publication_store_sha256,
 publication_genesis_sha256:h.pins.genesis_sha256,publication_head_sha256:v.report.head_sha256,publication_position:h.records.length,
 consumption_head_sha256:s.successor.pins.head_sha256,consumption_publication_sha256:sha(Buffer.from(JSON.stringify(consumed))),ticket_sha256:s.input.external_ticket_sha256,
 challenge:t.challenge,claim_sha256:sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0claim\0'+JSON.stringify(s.claim)),reserved_ms:p.reserved_ms,expires_ms:p.expires_ms,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 assert.deepEqual(p,expected,'Reservation source mismatch');
 pair('Reservation',h.policy.witnesses,p,r.signatures,S.messageFor);
 assert.ok(hex(source.external_reservation_sha256)&&S.receiptDigest(r)===source.external_reservation_sha256,'Independent reservation receipt mismatch');
 for(const w of policy.witnesses){
  const excluded=[...h.policy.witnesses];
  for(const item of h.records){const x=item.source;excluded.push(...x.history.policy.witnesses,...x.history.policy.excluded_roles,...x.input.history.policy.witnesses,x.input.observer,...x.input.time_witnesses,...x.input.trust.excluded_roles);}
  for(const k of excluded)assert.ok(w.id!==k.id&&w.spki_sha256!==k.spki_sha256,'Reservation ledger witness role overlap');
 }
 const sourceChallenges=new Set();
 for(const x of h.records){sourceChallenges.add(x.payload.challenge);sourceChallenges.add(x.payload.publication_challenge);for(const cp of x.source.successor.records)sourceChallenges.add(cp.payload.challenge);for(const e of x.source.input.history.records)sourceChallenges.add(e.payload.event.challenge);}
 return {p,sourceChallenges};
}
function state(policy){const genesis=genesisFor(policy);return {genesis,head:genesis,position:0,latest:null,entries:new Map(),used:new Set(),total:0};}
function prepare(policy,s,source,challenge){
 assert.ok(s.position<MAX_RECORDS,'Reservation ledger budget');const {p,sourceChallenges}=sourceFor(policy,source);
 if(s.latest)extend(s.latest,source.publication);
 assert.ok(!s.entries.has(p.challenge),'Reservation already recorded');
 assert.ok(hex(challenge)&&!s.used.has(challenge)&&!sourceChallenges.has(challenge),'Reservation ledger challenge replay');
 for(const k of s.used)assert.ok(!sourceChallenges.has(k),'Historical reservation nonce overlaps source');
 return {schema:'palaco.citadel.reservation-ledger/1',position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,ledger_challenge:challenge,
 ticket_challenge:p.challenge,reservation_sha256:source.external_reservation_sha256,reservation_bytes_sha256:sha(Buffer.from(JSON.stringify(source.reservation))),publication_head_sha256:p.publication_head_sha256,publication_position:p.publication_position,source_sha256:hash('source',source),
 scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(w,p){return Buffer.from(DOMAIN+'ledger\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function recordDigest(r){return hash('record',r);}
function advance(policy,s,r){
 exact(r,['payload','source','signatures']);const bytes=Buffer.byteLength(JSON.stringify(r));assert.ok(bytes<=MAX_BYTES&&s.total+bytes<=MAX_TOTAL_BYTES,'Reservation ledger byte budget');
 const p=prepare(policy,s,r.source,r.payload.ledger_challenge);assert.deepEqual(r.payload,p,'Reservation ledger payload mismatch');pair('Ledger',policy.witnesses,p,r.signatures,messageFor);
 const entries=new Map(s.entries);entries.set(p.ticket_challenge,r);
 return {...s,entries,latest:r.source.publication,head:recordDigest(r),position:s.position+1,used:new Set([...s.used,p.ledger_challenge]),total:s.total+bytes};
}
function replay({policy,records,pins,external_observations}){
 let s=state(policy);exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.equal(pins.genesis_sha256,s.genesis,'Reservation genesis mismatch');assert.ok(hex(pins.head_sha256)&&hex(pins.floor_sha256),'Independent ledger anchors required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Reservation ledger budget');assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 const heads=[s.head];for(const r of records){s=advance(policy,s,r);heads.push(s.head);}assert.equal(s.head,pins.head_sha256,'Reservation head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Reservation floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');for(const o of external_observations){exact(o,['position','record_sha256']);assert.ok(Number.isSafeInteger(o.position)&&o.position>=1&&o.position<=records.length,'Observation position mismatch');assert.equal(o.record_sha256,heads[o.position],'Conflicting reservation observation');}return s;
}
function proposal({history,source,challenge}){return prepare(history.policy,replay(history),source,challenge);}
function verifyHistory(h){const s=replay(h);return Object.freeze({schema:'palaco.citadel.verified-reservation-ledger/1',position:s.position,head_sha256:s.head,reservation_count:s.entries.size,ledger_signatures_verified:2*s.position,reservation_signatures_verified:2*s.position,publication_prefix_verified:true,global_single_use_verified:false,independent_organization_verified:false,authorization:'DENY',release_approved:false});}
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
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('reservation-ledger-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Publication history budget');let total=0;
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected publication record');const b=readExact(path.join(dir,n),MAX_BYTES);total+=b.length;assert.ok(total<=MAX_TOTAL_BYTES,'Publication byte budget');const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact publication encoding');return r;});
}
const name=i=>'reservation-ledger-'+String(i).padStart(4,'0')+'.json';
function storeFor(dest,policy){const d=directory(dest);assert.equal(Q.storeDigest(d),policy.reservation_store_sha256,'Publication storage identity mismatch');return d;}
function recover({directory:dest,trust}){
 const dir=storeFor(dest,trust.policy),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid publication lock');
 const r=verifyHistory({...trust,records:readRecords(dir)}),after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid publication lock');return Object.freeze({...r,writer_lock_present:!!(before||after),lock_clearance_approved:false});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=storeFor(dest,trust.policy),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.229 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});assert.deepEqual(trust.policy,previous_trust.policy,'Publication policy changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');for(const o of previous_trust.external_observations)assert.ok(trust.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.reservation-ledger-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}

function audit({directory:dest,publication_directory,publication,history,external_pins,external_publication_pins}){
 exact(external_pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.deepEqual(history.pins,external_pins,'Independent reservation anchors mismatch');
 const s=replay(history);assert.ok(s.position>0&&history.pins.floor_position===s.position,'Terminal reservation floor required');
 exact(external_publication_pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.deepEqual(publication.pins,external_publication_pins,'Independent publication anchors mismatch');
 V.verifyContinuity(publication);extend(s.latest,publication);
 const e=directory(publication_directory);assert.equal(Q.storeDigest(e),history.policy.publication_store_sha256,'Publication storage identity mismatch');
 const pr=J.recover({directory:e,trust:publication});assert.equal(pr.writer_lock_present,false,'Publication writer locked');
 const d=directory(dest);assert.equal(Q.storeDigest(d),history.policy.ticket_store_sha256,'Ticket storage identity mismatch');J.auditLocal({directory:d,history:publication});
 for(const [challenge,r] of s.entries){
  const raw=readExact(path.join(e,'start-reservation-'+challenge+'.json'),Q.MAX_BYTES);
  assert.equal(sha(raw),r.payload.reservation_bytes_sha256,'Published reservation bytes changed');
 }
 return Object.freeze({...verifyHistory(history),local_and_publication_prefix_verified:true,reservation_bytes_verified:true,atomic_inventory_verified:false,capture_gate_integrated:false,retry_authorized:false,cleanup_authorized:false});
}
module.exports=Object.freeze({LOCK,MAX_RECORDS,MAX_BYTES,genesisFor,recordDigest,messageFor,proposal,verifyHistory,append,recover,audit});
