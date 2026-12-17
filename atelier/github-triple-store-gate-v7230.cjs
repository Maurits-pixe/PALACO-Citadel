'use strict';
// A prospective third-store commitment and single-use marker. No operational authority.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),D=require('./github-ticket-ledger-v7223.cjs'),S=require('./github-start-reservation-v7228.cjs'),Z=require('./github-reservation-ledger-v7229.cjs'),O=require('./github-kernel-observation-v7220.cjs');
const PROFILE='triple-store-v7230.profile.json',LOCK=S.LOCK,MAX_BYTES=Q.MAX_BYTES;
const DOMAIN='PALACO-CITADEL-TRIPLE-STORE-V7230\0';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const qhash=(k,o)=>sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0'+k+'\0'+JSON.stringify(o));
const digest=o=>sha(Buffer.from(JSON.stringify(o)));
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain triple-store record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected triple-store fields');}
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
 try{fs.writeFileSync(fd,'PALACO v7.230 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(d);check();const r=fn(check);check();success=true;return r;}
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



function profileFor(h){return {schema:'palaco.citadel.triple-store-required/1',ticket_store_sha256:h.policy.ticket_store_sha256,publication_store_sha256:h.policy.publication_store_sha256,reservation_store_sha256:h.policy.reservation_store_sha256,reservation_genesis_sha256:h.pins.genesis_sha256,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};}
function requireProfile(d,h){assert.deepEqual(readExact(path.join(d,PROFILE),MAX_BYTES),Buffer.from(JSON.stringify(profileFor(h))),'Triple-store profile mismatch');}
function marker(f,c){assert.ok(hex(c),'Invalid ticket challenge');return path.join(f,'invocation-v7230-'+c+'.json');}
function reservationFile(e,c){assert.ok(hex(c),'Invalid ticket challenge');return path.join(e,'start-reservation-'+c+'.json');}
function localStart(d,c){return path.join(d,'ticket-finality-'+c+'.started.json');}
function verifyLedger(args){
 const h=args.reservation_history,pins=args.external_ledger_pins;
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.deepEqual(h.pins,pins,'Independent reservation ledger anchors mismatch');
 const r=Z.verifyHistory(h);assert.ok(r.position>0&&pins.floor_position===r.position&&pins.floor_sha256===r.head_sha256,'Terminal reservation ledger floor required');
 const f=directory(args.reservation_directory);assert.equal(Q.storeDigest(f),h.policy.reservation_store_sha256,'Third-store identity mismatch');
 const disk=Z.recover({directory:f,trust:h});assert.equal(disk.writer_lock_present,false,'Reservation ledger writer locked');assert.equal(disk.head_sha256,r.head_sha256,'Reservation ledger head changed');
 return {h,f,r};
}
function preflight(args,profile=true){
 const {v,p,hash}=S.verify(args),{h,f,r}=verifyLedger(args),d=v.dir,e=directory(args.publication_directory);
 assert.equal(h.policy.ticket_store_sha256,Q.storeDigest(d),'Ticket store mismatch');
 assert.equal(h.policy.publication_store_sha256,Q.storeDigest(e),'Publication store mismatch');
 assert.equal(h.policy.publication_genesis_sha256,args.publication.pins.genesis_sha256,'Publication genesis mismatch');
 const last=h.records.at(-1);assert.equal(last.payload.ticket_challenge,p.challenge,'Latest reservation commitment required');
 assert.deepEqual(last.source,{publication:args.publication,reservation:args.reservation,external_reservation_sha256:args.external_reservation_sha256},'Reservation ledger source mismatch');
 assert.equal(last.payload.reservation_sha256,hash,'Reservation receipt mismatch');
 for(const record of h.records.slice(0,-1)){
  const c=record.payload.ticket_challenge;
  // A prior commitment is never silently discarded, even if execution did not complete.
  assert.equal(sha(readExact(reservationFile(e,c),MAX_BYTES)),record.payload.reservation_bytes_sha256,'Historical reservation bytes changed');
 }
 if(profile)requireProfile(d,h);
 return {v,p,hash,h,f,r,d,e,last};
}
function enable(args){
 const d=directory(args.directory);
 return locked(d,check=>{
  const x=preflight(args,false);assert.equal(stat(marker(x.f,x.p.challenge)),null,'Third-store invocation already present');
  assert.equal(stat(reservationFile(x.e,x.p.challenge)),null,'External reservation already present');
  assert.equal(stat(localStart(d,x.p.challenge)),null,'Local start already present');
  check();publish(d,path.join(d,PROFILE),profileFor(x.h));return Object.freeze({status:'TRIPLE_STORE_REQUIRED_REVIEW_ONLY',authorization:'DENY'});
 });
}
function verify(args){return preflight(args);}
function capture(args){
 const d=directory(args.directory);
 return locked(d,check=>{
  const x=preflight(args),{p,v,h,f,e,r,hash}=x,started_ms=Date.now();
  assert.ok(started_ms>=p.reserved_ms&&started_ms<=p.expires_ms,'Reservation not active');
  assert.equal(stat(localStart(d,p.challenge)),null,'Local start already present');
  const m={schema:'palaco.citadel.third-store-invocation/1',challenge:p.challenge,reservation_sha256:hash,reservation_ledger_head_sha256:r.head_sha256,reservation_record_sha256:Z.recordDigest(x.last),started_ms,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
  const target=marker(f,p.challenge),raw=Buffer.from(JSON.stringify(m));
  // Permanent, exclusive third-store claim precedes all remaining publications and observation.
  check();publish(f,target,m);
  const reservationTarget=reservationFile(e,p.challenge),reservationRaw=Buffer.from(JSON.stringify(args.reservation));
  publish(e,reservationTarget,args.reservation);
  const again=preflight(args);assert.equal(again.r.head_sha256,r.head_sha256,'Reservation ledger changed');
  const start={schema:'palaco.citadel.consumption-start/1',challenge:p.challenge,checkpoint_head_sha256:v.head,claim_sha256:qhash('claim',v.c),started_ms};
  check();publish(d,localStart(d,p.challenge),start);check();
  assert.deepEqual(readExact(target,MAX_BYTES),raw,'Third-store invocation changed');assert.deepEqual(readExact(reservationTarget,MAX_BYTES),reservationRaw,'External reservation changed');
  assert.equal(Q.storeDigest(f),h.policy.reservation_store_sha256,'Third-store identity changed');assert.equal(Q.storeDigest(e),h.policy.publication_store_sha256,'Publication store changed');
  verifyLedger(args);assert.ok(Date.now()>=started_ms&&Date.now()<=p.expires_ms,'Reservation expired before observation');
  const observation=O.acquire({directory:args.journal_directory,history:args.input.history,challenge:p.challenge});
  const completed_ms=Date.now();assert.ok(completed_ms>=started_ms&&completed_ms<=p.expires_ms&&completed_ms-started_ms>=observation.elapsed_ms-1,'Observation outside reservation window');
  const result={schema:'palaco.citadel.prospective-capture/1',ticket_sha256:args.input.external_ticket_sha256,claim_sha256:qhash('claim',v.c),completed_ms,observation};
  check();publish(d,file(d,p,'captured'),result);const post_inventory=D.scanStore({directory:d,store_sha256:p.ticket_store_sha256});onlyAdvance(v.after,post_inventory,p.challenge,'captured',digest(result));requireProfile(d,h);
  assert.deepEqual(readExact(target,MAX_BYTES),raw,'Third-store invocation changed');assert.deepEqual(readExact(reservationTarget,MAX_BYTES),reservationRaw,'External reservation changed');
  return Object.freeze({status:'CAPTURED_PENDING_NEXT_CHECKPOINT',result,capture_sha256:qhash('capture',result),post_inventory,reservation_sha256:hash,reservation_ledger_head_sha256:r.head_sha256,invocation_sha256:sha(DOMAIN+JSON.stringify(m)),third_store_marker_published:true,global_single_use_verified:false,authorization:'DENY',worker_execution_authorized:false});
 });
}
module.exports=Object.freeze({PROFILE,LOCK,enable,verify,capture});
