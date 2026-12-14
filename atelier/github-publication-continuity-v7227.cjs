'use strict';
// Opt-in publication gate with cross-ticket checkpoint continuity.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),D=require('./github-ticket-ledger-v7223.cjs'),F=require('./github-consumption-finality-v7225.cjs'),J=require('./github-consumption-publication-v7226.cjs'),O=require('./github-kernel-observation-v7220.cjs');
const PROFILE='publication-required-v7227.profile.json',LOCK=F.LOCK,MAX_BYTES=Q.MAX_BYTES;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const qhash=(k,o)=>sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0'+k+'\0'+JSON.stringify(o));
const digest=o=>sha(Buffer.from(JSON.stringify(o)));
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain publication gate record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected publication gate fields');}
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
 try{fs.writeFileSync(fd,'PALACO v7.227 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(d);check();const r=fn(check);check();success=true;return r;}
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

function extend(old,next){
 assert.deepEqual(next.policy,old.policy,'Cross-ticket ledger policy changed');
 assert.ok(next.records.length>=old.records.length,'Cross-ticket ledger rollback');
 assert.deepEqual(next.records.slice(0,old.records.length),old.records,'Cross-ticket checkpoint fork');
 assert.ok(next.pins.floor_position>=old.pins.floor_position,'Cross-ticket floor rollback');
 for(const o of old.external_observations)assert.ok(next.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Cross-ticket observation omitted');
}
function verifyContinuity(history){
 const report=J.verifyHistory(history);let latest=null;
 const consumed=new Map(),ledgerChallenges=new Set(),publicationChallenges=new Set(history.records.map(r=>r.payload.publication_challenge));
 for(const r of history.records){
  const s=r.source;
  for(const cp of s.successor.records){ledgerChallenges.add(cp.payload.challenge);assert.ok(!publicationChallenges.has(cp.payload.challenge),'Publication nonce overlaps ledger challenge');}
  if(r.payload.kind==='CONSUMED'){
   if(latest)extend(latest,s.history);
   latest=s.successor;consumed.set(r.payload.challenge,r);
  }
  // STARTED may arrive later for an older ticket; v7.226 verifies the exact original source.
 }
 return {report,latest,consumed};
}
function anchored(h,pins){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.deepEqual(h.pins,pins,'Independent publication anchors mismatch');
 return verifyContinuity(h);
}
function profileFor(policy,pins){return {schema:'palaco.citadel.publication-required/1',ticket_store_sha256:policy.ticket_store_sha256,publication_store_sha256:policy.publication_store_sha256,publication_genesis_sha256:pins.genesis_sha256,ledger_genesis_sha256:policy.ledger_genesis_sha256,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};}
function requireProfile(dir,h){assert.deepEqual(readExact(path.join(dir,PROFILE),MAX_BYTES),Buffer.from(JSON.stringify(profileFor(h.policy,h.pins))),'Publication profile mismatch');}
function storedPublication(publication_directory,history,external_publication_pins){
 const v=anchored(history,external_publication_pins),r=J.recover({directory:publication_directory,trust:history});
 assert.equal(r.writer_lock_present,false,'Publication writer locked');assert.equal(r.head_sha256,v.report.head_sha256,'Publication head changed');
 return v;
}
function enable({directory:dest,publication_directory,history,external_pins,publication,external_publication_pins}){
 const d=directory(dest);
 return locked(d,check=>{
  assert.deepEqual(history.pins,external_pins,'Independent ledger anchors mismatch');const ledger=D.audit({directory:d,history});
  assert.equal(ledger.consumed_count,0,'Cannot enable after consumption');
  const v=storedPublication(publication_directory,publication,external_publication_pins);assert.equal(v.report.position,0,'Empty publication genesis required');
  assert.equal(publication.policy.ticket_store_sha256,Q.storeDigest(d),'Ticket store mismatch');assert.equal(publication.policy.ledger_genesis_sha256,history.pins.genesis_sha256,'Ledger genesis mismatch');
  J.auditLocal({directory:d,history:publication});check();publish(d,path.join(d,PROFILE),profileFor(publication.policy,publication.pins));
  return Object.freeze({status:'PUBLICATION_REQUIRED_REVIEW_ONLY',authorization:'DENY'});
 });
}
function verifyExternal(args){
 const d=directory(args.directory),h=args.publication,v=storedPublication(args.publication_directory,h,args.external_publication_pins);
 requireProfile(d,h);assert.ok(v.report.position>0,'Signed consumption publication required');assert.equal(h.pins.floor_position,h.records.length,'Publication must be externally floored');assert.equal(h.pins.floor_sha256,v.report.head_sha256,'Publication floor mismatch');
 const c=F.verifyConsumption(args),challenge=c.p.challenge,record=v.consumed.get(challenge);
 assert.ok(record,'Consumption publication missing');assert.ok(!h.records.some(r=>r.payload.kind==='STARTED'&&r.payload.challenge===challenge),'Historically started ticket cannot be retried');
 assert.deepEqual(record.source,{input:args.input,history:args.history,successor:args.successor,claim:c.c,start:null},'Consumption publication source mismatch');
 assert.deepEqual(v.latest,args.successor,'Capture requires latest published consumption checkpoint');
 J.auditLocal({directory:d,history:h});return {...c,publication_head_sha256:v.report.head_sha256};
}
function capture(args){
 const d=directory(args.directory);
 assert.equal(stat(path.join(d,'start-reservation-v7228.profile.json')),null,'Protected store requires v7.228 start reservation gate');
 return locked(d,check=>{
  const v=verifyExternal(args),{p,c}=v,started_ms=Date.now();active(p,started_ms);assert.ok(started_ms>=c.claimed_ms,'Start time rollback');
  const start={schema:'palaco.citadel.consumption-start/1',challenge:p.challenge,checkpoint_head_sha256:v.head,claim_sha256:qhash('claim',c),started_ms};
  check();publish(d,path.join(d,'ticket-finality-'+p.challenge+'.started.json'),start);check();
  // Recheck the independently anchored store immediately before the fixed observer.
  storedPublication(args.publication_directory,args.publication,args.external_publication_pins);
  const observation=O.acquire({directory:args.journal_directory,history:args.input.history,challenge:p.challenge});
  const completed_ms=Date.now();active(p,completed_ms);assert.ok(completed_ms>=started_ms&&completed_ms-started_ms>=observation.elapsed_ms-1,'Local observation time inconsistent');
  const result={schema:'palaco.citadel.prospective-capture/1',ticket_sha256:args.input.external_ticket_sha256,claim_sha256:qhash('claim',c),completed_ms,observation};
  check();publish(d,file(d,p,'captured'),result);const post_inventory=D.scanStore({directory:d,store_sha256:p.store_sha256});onlyAdvance(v.after,post_inventory,p.challenge,'captured',digest(result));requireProfile(d,args.publication);
  return Object.freeze({status:'CAPTURED_PENDING_NEXT_CHECKPOINT',result,capture_sha256:qhash('capture',result),post_inventory,publication_head_sha256:v.publication_head_sha256,publication_gate_verified:true,external_start_published:false,global_single_use_verified:false,authorization:'DENY',worker_execution_authorized:false});
 });
}
module.exports=Object.freeze({PROFILE,LOCK,verifyContinuity,enable,verifyExternal,capture});
