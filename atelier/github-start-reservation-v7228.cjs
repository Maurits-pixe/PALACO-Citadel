'use strict';
// Separate-store reservation is permanent before the fixed observer. Cooperating host/storage assumed.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),D=require('./github-ticket-ledger-v7223.cjs'),V=require('./github-publication-continuity-v7227.cjs'),O=require('./github-kernel-observation-v7220.cjs');
const PROFILE='start-reservation-v7228.profile.json',LOCK=V.LOCK,MAX_BYTES=Q.MAX_BYTES;
const DOMAIN='PALACO-CITADEL-START-RESERVATION-V7228\0';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const qhash=(k,o)=>sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0'+k+'\0'+JSON.stringify(o));
const digest=o=>sha(Buffer.from(JSON.stringify(o)));
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain reservation record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected reservation fields');}
function active(p,now){assert.ok(Number.isSafeInteger(now)&&now>=p.opened_ms&&now<=p.expires_ms,'Ticket not active');}
function file(d,p,kind){return path.join(d,'prospective-'+p.challenge+'.'+kind+'.json');}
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



function publish(d,target,value){
 const raw=Buffer.from(JSON.stringify(value));assert.ok(raw.length>0&&raw.length<=MAX_BYTES,'Ticket record byte budget');
 const tmp=path.join(d,'.prospective-'+crypto.randomBytes(16).toString('hex')+'.tmp'),fd=fs.openSync(tmp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 assert.deepEqual(readExact(tmp,MAX_BYTES),raw,'Staged record changed');
 try{fs.linkSync(tmp,target);syncDir(d);}finally{fs.unlinkSync(tmp);syncDir(d);}
 assert.deepEqual(readExact(target,MAX_BYTES),raw,'Published record changed');
}
function read(d,p,kind){
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(readExact(file(d,p,kind),MAX_BYTES)),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact ticket record');return r;
}

function locked(d,fn){
 const f=path.join(d,LOCK),fd=fs.openSync(f,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 function check(){const a=fs.fstatSync(fd,{bigint:true}),b=fs.lstatSync(f,{bigint:true});assert.ok(a.isFile()&&a.nlink===1n&&b.isFile()&&b.nlink===1n,'Invalid finality lock');for(const k of ['dev','ino','size','mtimeNs','ctimeNs'])assert.equal(a[k],b[k],'Finality lock replaced');}
 try{fs.writeFileSync(fd,'PALACO v7.228 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(d);check();const r=fn(check);check();success=true;return r;}
 finally{try{if(success){check();fs.unlinkSync(f);syncDir(d);}}finally{fs.closeSync(fd);}}
}
function onlyAdvance(before,after,challenge,kind,value){
 assert.equal(after.length,before.length,'Unexpected ticket inventory growth');
 let found=false;for(let i=0;i<before.length;i++){
  const a=before[i],b=after[i];assert.equal(b.challenge,a.challenge,'Ticket inventory order changed');
  if(a.challenge===challenge){found=true;assert.equal(a[kind],null,'Stage already present');assert.ok(hex(value),'Invalid stage digest');assert.deepEqual(b,{...a,[kind]:value},'Unexpected target stage change');}
  else assert.deepEqual(b,a,'Unrelated ticket changed');
 }assert.ok(found,'Ticket missing from checkpoint');
}


function profileFor(h){
 return {schema:'palaco.citadel.start-reservation-required/1',ticket_store_sha256:h.policy.ticket_store_sha256,publication_store_sha256:h.policy.publication_store_sha256,publication_genesis_sha256:h.pins.genesis_sha256,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function requireProfile(d,h){assert.deepEqual(readExact(path.join(d,PROFILE),MAX_BYTES),Buffer.from(JSON.stringify(profileFor(h))),'Reservation profile mismatch');}
function externalDir(args){
 const d=directory(args.publication_directory);assert.equal(Q.storeDigest(d),args.publication.policy.publication_store_sha256,'Reservation storage identity mismatch');return d;
}
function reservationFile(e,challenge){assert.ok(hex(challenge),'Invalid ticket challenge');return path.join(e,'start-reservation-'+challenge+'.json');}
function localStart(d,challenge){return path.join(d,'ticket-finality-'+challenge+'.started.json');}
function enable(args){
 const d=directory(args.directory);
 return locked(d,check=>{
  const v=V.verifyExternal(args),e=externalDir(args);
  assert.equal(stat(localStart(d,v.p.challenge)),null,'Local start already present');
  assert.equal(stat(reservationFile(e,v.p.challenge)),null,'External reservation already present');
  check();publish(d,path.join(d,PROFILE),profileFor(args.publication));
  return Object.freeze({status:'RESERVATION_REQUIRED_REVIEW_ONLY',authorization:'DENY'});
 });
}
function prepare(args,v){
 const p=v.p,h=args.publication,e=externalDir(args);requireProfile(v.dir,h);
 assert.ok(Number.isSafeInteger(args.reserved_ms)&&args.reserved_ms>=v.c.claimed_ms,'Reservation predates claim');active(p,args.reserved_ms);
 assert.ok(Number.isSafeInteger(args.expires_ms)&&args.expires_ms>args.reserved_ms&&args.expires_ms<=p.expires_ms,'Reservation window invalid');
 const r=h.records.find(r=>r.payload.kind==='CONSUMED'&&r.payload.challenge===p.challenge);
 assert.ok(r,'Consumption publication missing');
 return {schema:'palaco.citadel.prospective-start-reservation/1',ticket_store_sha256:p.store_sha256,publication_store_sha256:Q.storeDigest(e),
 publication_genesis_sha256:h.pins.genesis_sha256,publication_head_sha256:v.publication_head_sha256,publication_position:h.records.length,
 consumption_head_sha256:v.head,consumption_publication_sha256:sha(Buffer.from(JSON.stringify(r))),ticket_sha256:args.input.external_ticket_sha256,
 challenge:p.challenge,claim_sha256:qhash('claim',v.c),reserved_ms:args.reserved_ms,expires_ms:args.expires_ms,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function payloadFor(args){return prepare(args,V.verifyExternal(args));}
function messageFor(w,p){return Buffer.from(DOMAIN+'reserve\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function receiptDigest(r){return sha(DOMAIN+'receipt\0'+JSON.stringify(r));}
function verify(args){
 const v=V.verifyExternal(args),p=prepare(args,v),r=args.reservation;
 exact(r,['payload','signatures']);assert.deepEqual(r.payload,p,'Reservation payload mismatch');
 assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two reservation signatures required');
 for(let i=0;i<2;i++){
  const w=args.publication.policy.witnesses[i],s=r.signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Reservation signer mismatch');assert.equal(s.spki_sha256,w.spki_sha256,'Reservation key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid reservation signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Reservation signature rejected');
 }
 const hash=receiptDigest(r);assert.ok(hex(args.external_reservation_sha256)&&hash===args.external_reservation_sha256,'Independent reservation receipt mismatch');
 return {v,p,hash};
}
function capture(args){
 const d=directory(args.directory);
 assert.equal(stat(path.join(d,'triple-store-v7230.profile.json')),null,'Protected store requires v7.230 triple-store gate');
 return locked(d,check=>{
  const {v,p,hash}=verify(args),e=externalDir(args),target=reservationFile(e,p.challenge);
  const started_ms=Date.now();assert.ok(started_ms>=p.reserved_ms&&started_ms<=p.expires_ms,'Reservation not active');
  assert.equal(stat(localStart(d,p.challenge)),null,'Local start already present');
  check();
  // Exact signed receipt published with no overwrite, fsync and readback in the separate store.
  // Never removed by this module, even when later checks or acquisition fail.
  publish(e,target,args.reservation);
  assert.equal(Q.storeDigest(e),p.publication_store_sha256,'Reservation storage changed');
  const raw=Buffer.from(JSON.stringify(args.reservation));assert.deepEqual(readExact(target,MAX_BYTES),raw,'External reservation changed');
  const again=verify(args);assert.equal(again.hash,hash,'Reservation changed');check();
  const start={schema:'palaco.citadel.consumption-start/1',challenge:p.challenge,checkpoint_head_sha256:v.head,claim_sha256:qhash('claim',v.c),started_ms};
  publish(d,localStart(d,p.challenge),start);check();
  assert.deepEqual(readExact(target,MAX_BYTES),raw,'External reservation changed');assert.equal(Q.storeDigest(e),p.publication_store_sha256,'Reservation storage changed');
  assert.ok(Date.now()>=started_ms&&Date.now()<=p.expires_ms,'Reservation expired before observation');
  const observation=O.acquire({directory:args.journal_directory,history:args.input.history,challenge:p.challenge});
  const completed_ms=Date.now();assert.ok(completed_ms>=started_ms&&completed_ms<=p.expires_ms&&completed_ms-started_ms>=observation.elapsed_ms-1,'Observation outside reservation window');
  const result={schema:'palaco.citadel.prospective-capture/1',ticket_sha256:args.input.external_ticket_sha256,claim_sha256:qhash('claim',v.c),completed_ms,observation};
  check();publish(d,file(d,p,'captured'),result);const post_inventory=D.scanStore({directory:d,store_sha256:p.ticket_store_sha256});onlyAdvance(v.after,post_inventory,p.challenge,'captured',digest(result));requireProfile(d,args.publication);
  assert.deepEqual(readExact(target,MAX_BYTES),raw,'External reservation changed');
  return Object.freeze({status:'CAPTURED_PENDING_NEXT_CHECKPOINT',result,capture_sha256:qhash('capture',result),post_inventory,reservation_sha256:hash,separate_store_reservation_published:true,global_single_use_verified:false,authorization:'DENY',worker_execution_authorized:false});
 });
}
function inspect({publication_directory,publication,external_publication_pins,challenge}){
 assert.ok(hex(challenge),'Invalid ticket challenge');assert.deepEqual(publication.pins,external_publication_pins,'Independent publication anchors mismatch');V.verifyContinuity(publication);
 const e=directory(publication_directory);assert.equal(Q.storeDigest(e),publication.policy.publication_store_sha256,'Reservation storage identity mismatch');
 const s=stat(reservationFile(e,challenge));if(s)assert.ok(s.isFile()&&s.nlink===1n,'Invalid reservation file');
 return Object.freeze({reservation_present:!!s,reservation_signature_verified:false,retry_authorized:false,cleanup_authorized:false,authorization:'DENY'});
}
module.exports=Object.freeze({PROFILE,LOCK,enable,payloadFor,messageFor,receiptDigest,verify,capture,inspect});
