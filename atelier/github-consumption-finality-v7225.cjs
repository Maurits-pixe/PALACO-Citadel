'use strict';
// Opt-in protected store. External consumption checkpoint precedes the fixed observer.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-prospective-ticket-v7222.cjs'),D=require('./github-ticket-ledger-v7223.cjs'),A=require('./github-ticket-admission-v7224.cjs'),O=require('./github-kernel-observation-v7220.cjs');
const PROFILE='ticket-finality-v7225.profile.json',LOCK=A.LOCK,MAX_BYTES=Q.MAX_BYTES;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const qhash=(k,o)=>sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0'+k+'\0'+JSON.stringify(o));
const digest=o=>sha(Buffer.from(JSON.stringify(o)));
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain finality record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected finality fields');}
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

function anchors(h,pins){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);assert.deepEqual(h.pins,pins,'Independent finality anchors mismatch');return D.verifyHistory(h);
}
function profileFor(h){return {schema:'palaco.citadel.protected-ticket-store/1',store_sha256:h.policy.store_sha256,genesis_sha256:h.pins.genesis_sha256,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};}
function requireProfile(d,h){
 const raw=readExact(path.join(d,PROFILE),MAX_BYTES),expected=Buffer.from(JSON.stringify(profileFor(h)));
 assert.deepEqual(raw,expected,'Protected store profile mismatch');assert.equal(Q.storeDigest(d),h.policy.store_sha256,'Protected store identity mismatch');
}
function locked(d,fn){
 const f=path.join(d,LOCK),fd=fs.openSync(f,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 function check(){const a=fs.fstatSync(fd,{bigint:true}),b=fs.lstatSync(f,{bigint:true});assert.ok(a.isFile()&&a.nlink===1n&&b.isFile()&&b.nlink===1n,'Invalid finality lock');for(const k of ['dev','ino','size','mtimeNs','ctimeNs'])assert.equal(a[k],b[k],'Finality lock replaced');}
 try{fs.writeFileSync(fd,'PALACO v7.225 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(d);check();const r=fn(check);check();success=true;return r;}
 finally{try{if(success){check();fs.unlinkSync(f);syncDir(d);}}finally{fs.closeSync(fd);}}
}
function enable({directory:dest,history,external_pins}){
 const d=directory(dest),r=anchors(history,external_pins);assert.equal(r.position,0,'Protected store requires empty checkpoint genesis');
 return locked(d,check=>{D.audit({directory:d,history});assert.equal(Q.storeDigest(d),history.policy.store_sha256,'Protected store identity mismatch');check();publish(d,path.join(d,PROFILE),profileFor(history));return Object.freeze({status:'PROTECTED_REVIEW_ONLY',authorization:'DENY'});});
}
function onlyAdvance(before,after,challenge,kind,value){
 assert.equal(after.length,before.length,'Unexpected ticket inventory growth');
 let found=false;for(let i=0;i<before.length;i++){
  const a=before[i],b=after[i];assert.equal(b.challenge,a.challenge,'Ticket inventory order changed');
  if(a.challenge===challenge){found=true;assert.equal(a[kind],null,'Stage already present');assert.ok(hex(value),'Invalid stage digest');assert.deepEqual(b,{...a,[kind]:value},'Unexpected target stage change');}
  else assert.deepEqual(b,a,'Unrelated ticket changed');
 }assert.ok(found,'Ticket missing from checkpoint');
}
function claim({directory:dest,input,history,external_pins}){
 const d=directory(dest);
 return locked(d,check=>{
  requireProfile(d,history);const a=A.verifyAdmission({directory:d,input,history,external_pins}),p=a.ticket;
  const claimed_ms=Date.now();active(p,claimed_ms);check();
  const c={schema:'palaco.citadel.prospective-claim/1',ticket_sha256:input.external_ticket_sha256,challenge:p.challenge,claimed_ms};
  publish(d,file(d,p,'claimed'),c);
  const post_inventory=D.scanStore({directory:d,store_sha256:p.store_sha256});onlyAdvance(a.entries,post_inventory,p.challenge,'claimed',digest(c));
  requireProfile(d,history);return Object.freeze({claim:c,post_inventory,previous_head_sha256:a.report.head_sha256,status:'CONSUMED_PENDING_EXTERNAL_CHECKPOINT',observation_invoked:false,authorization:'DENY'});
 });
}
function verifyConsumption({directory:dest,input,history,external_pins,successor,external_successor_pins}){
 const d=directory(dest),p=Q.verifyTicket(input),a=anchors(history,external_pins),b=anchors(successor,external_successor_pins);
 requireProfile(d,history);assert.ok(a.position>0,'Signed issued checkpoint required');
 assert.equal(history.policy.store_sha256,p.store_sha256,'Checkpoint store mismatch');assert.deepEqual(successor.policy,history.policy,'Checkpoint policy changed');
 assert.equal(successor.records.length,history.records.length+1,'Exactly one consumption checkpoint required');
 assert.deepEqual(successor.records.slice(0,-1),history.records,'Checkpoint prefix changed');
 assert.equal(successor.pins.floor_position,successor.records.length,'Consumption checkpoint must be externally floored');assert.equal(successor.pins.floor_sha256,b.head_sha256,'Consumption floor mismatch');
 for(const o of history.external_observations)assert.ok(successor.external_observations.some(n=>n.position===o.position&&n.record_sha256===o.record_sha256),'Historical observation omitted');
 const roles=[...input.history.policy.witnesses,input.observer,...input.time_witnesses];
 for(const w of history.policy.witnesses)for(const k of [...roles,...input.trust.excluded_roles])assert.ok(w.id!==k.id&&w.spki_sha256!==k.spki_sha256,'Consumption checkpoint role overlap');
 for(const k of roles)assert.ok(history.policy.excluded_roles.some(w=>w.id===k.id&&w.spki_sha256===k.spki_sha256),'Ticket role missing from checkpoint exclusions');
 const before=history.records.at(-1).payload.entries,after=successor.records.at(-1).payload.entries,e=before.find(e=>e.challenge===p.challenge);
 assert.ok(e&&e.issued===digest(input.ticket)&&e.claimed===null&&e.captured===null&&e.closed===null,'Unconsumed issued checkpoint required');
 const c=read(d,p,'claimed');exact(c,['schema','ticket_sha256','challenge','claimed_ms']);assert.equal(c.schema,'palaco.citadel.prospective-claim/1');assert.equal(c.ticket_sha256,input.external_ticket_sha256,'Claim ticket mismatch');assert.equal(c.challenge,p.challenge,'Claim challenge mismatch');active(p,c.claimed_ms);
 onlyAdvance(before,after,p.challenge,'claimed',digest(c));D.audit({directory:d,history:successor});
 return {dir:d,p,c,after,head:b.head_sha256};
}
function capture(args){
 const d=directory(args.directory);
 assert.equal(stat(path.join(d,'publication-required-v7227.profile.json')),null,'Protected store requires v7.227 publication gate');
 return locked(d,check=>{
  const v=verifyConsumption(args),{p,c}=v,started_ms=Date.now();active(p,started_ms);assert.ok(started_ms>=c.claimed_ms,'Start time rollback');
  // Permanent local no-clobber invocation marker. No retry after any observer failure.
  const start={schema:'palaco.citadel.consumption-start/1',challenge:p.challenge,checkpoint_head_sha256:v.head,claim_sha256:qhash('claim',c),started_ms};
  check();publish(d,path.join(d,'ticket-finality-'+p.challenge+'.started.json'),start);check();
  const observation=O.acquire({directory:args.journal_directory,history:args.input.history,challenge:p.challenge});
  const completed_ms=Date.now();active(p,completed_ms);assert.ok(completed_ms>=started_ms&&completed_ms-started_ms>=observation.elapsed_ms-1,'Local observation time inconsistent');
  const result={schema:'palaco.citadel.prospective-capture/1',ticket_sha256:args.input.external_ticket_sha256,claim_sha256:qhash('claim',c),completed_ms,observation};
  check();publish(d,file(d,p,'captured'),result);const post_inventory=D.scanStore({directory:d,store_sha256:p.store_sha256});onlyAdvance(v.after,post_inventory,p.challenge,'captured',digest(result));requireProfile(d,args.successor);
  return Object.freeze({status:'CAPTURED_PENDING_NEXT_CHECKPOINT',result,capture_sha256:qhash('capture',result),post_inventory,consumption_checkpoint_verified:true,external_capture_published:false,global_single_use_verified:false,authorization:'DENY',worker_execution_authorized:false});
 });
}
module.exports=Object.freeze({PROFILE,LOCK,enable,claim,verifyConsumption,capture});
