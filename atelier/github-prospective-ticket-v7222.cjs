'use strict';
// Prospective local ticket consumption. Trusted cooperating filesystem and local clock required.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const R=require('./github-resource-recovery-v7216.cjs'),O=require('./github-kernel-observation-v7220.cjs'),T=require('./github-temporal-provenance-v7221.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0',MAX_WINDOW_MS=30000,MAX_BYTES=640*1024;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain ticket record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected ticket fields');}
function time(n){assert.ok(Number.isSafeInteger(n)&&n>=0,'Invalid ticket timestamp');return n;}
function ticketDigest(r){return hash('ticket',r);}
function messageFor(role,w,p){assert.ok(['issue','close'].includes(role),'Invalid ticket signing role');return Buffer.from(DOMAIN+role+'\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function pair(role,w,p,s){
 assert.ok(Array.isArray(s)&&s.length===2,'Two ticket signatures required');
 for(let i=0;i<2;i++){const a=s[i],k=w[i];exact(a,['id','spki_sha256','signature']);assert.equal(a.id,k.id,'Ticket signer mismatch');assert.equal(a.spki_sha256,k.spki_sha256,'Ticket key mismatch');assert.ok(typeof a.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(a.signature),'Invalid ticket signature');const b=Buffer.from(a.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),a.signature);assert.ok(crypto.verify(null,messageFor(role,k,p),crypto.createPublicKey(k.public_key_pem),b),'Ticket signature rejected');}
}
function ticketPayload({history,observer,time_witnesses,trust,opened_ms,expires_ms}){
 exact(trust,['store_sha256','journal_head_sha256','observer_sha256','observer_build_sha256','time_roster_sha256','challenge','excluded_roles']);
 for(const k of ['store_sha256','journal_head_sha256','observer_sha256','observer_build_sha256','time_roster_sha256','challenge'])assert.ok(hex(trust[k]),'Independent ticket anchor required');
 const h=R.verifyHistory(history);assert.equal(h.head_sha256,trust.journal_head_sha256,'Journal head mismatch');
 assert.equal(T.observerDigest(observer),trust.observer_sha256,'Observer identity mismatch');assert.equal(governanceDigest(time_witnesses),trust.time_roster_sha256,'Time roster mismatch');
 assert.ok(!history.records.some(r=>r.payload.event.challenge===trust.challenge),'Challenge overlaps journal');
 const ids=new Set(),keys=new Set();for(const w of [...history.policy.witnesses,observer,...time_witnesses]){assert.ok(!ids.has(w.id)&&!keys.has(w.spki_sha256),'Ticket role overlap');ids.add(w.id);keys.add(w.spki_sha256);}
 assert.ok(Array.isArray(trust.excluded_roles)&&trust.excluded_roles.length<=256,'Exclusion budget');
 for(const e of trust.excluded_roles){exact(e,['id','spki_sha256']);assert.ok(typeof e.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(e.id)&&hex(e.spki_sha256),'Invalid excluded role');for(const w of [observer,...time_witnesses])assert.ok(w.id!==e.id&&w.spki_sha256!==e.spki_sha256,'Excluded role overlap');}
 time(opened_ms);time(expires_ms);assert.ok(expires_ms>opened_ms&&expires_ms-opened_ms<=MAX_WINDOW_MS,'Ticket window exceeded');
 return {schema:'palaco.citadel.prospective-ticket/1',store_sha256:trust.store_sha256,journal_genesis_sha256:history.pins.genesis_sha256,journal_head_sha256:h.head_sha256,challenge:trust.challenge,observer_sha256:trust.observer_sha256,observer_build_sha256:trust.observer_build_sha256,time_roster_sha256:trust.time_roster_sha256,excluded_roles_sha256:hash('exclusions',trust.excluded_roles),opened_ms,expires_ms,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyTicket(input){
 const p=ticketPayload(input);exact(input.ticket,['payload','signatures']);assert.deepEqual(input.ticket.payload,p,'Ticket payload mismatch');pair('issue',input.time_witnesses,p,input.ticket.signatures);
 assert.ok(hex(input.external_ticket_sha256)&&ticketDigest(input.ticket)===input.external_ticket_sha256,'Independent ticket mismatch');return p;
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



function storeDigest(dest){
 const d=directory(dest),s=fs.lstatSync(d,{bigint:true});return hash('store',{path:d,dev:String(s.dev),ino:String(s.ino)});
}
function storeFor(dest,p){const d=directory(dest);assert.equal(storeDigest(d),p.store_sha256,'Ticket store identity mismatch');return d;}
function file(d,p,kind){return path.join(d,'prospective-'+p.challenge+'.'+kind+'.json');}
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
function active(p,now){time(now);assert.ok(now>=p.opened_ms&&now<=p.expires_ms,'Ticket not active');}
function checkStored(d,p,input){assert.deepEqual(read(d,p,'issued'),input.ticket,'Stored ticket mismatch');}
function issue({directory:dest,input}){
 const p=verifyTicket(input),d=storeFor(dest,p);active(p,Date.now());
 assert.equal(stat(file(d,p,'claimed')),null,'Ticket already consumed');assert.equal(stat(file(d,p,'closed')),null,'Ticket already closed');
 publish(d,file(d,p,'issued'),input.ticket);
 return Object.freeze({ticket_sha256:input.external_ticket_sha256,status:'ISSUED',authorization:'DENY',worker_execution_authorized:false});
}
function capture({directory:dest,journal_directory,input}){
 const p=verifyTicket(input),d=storeFor(dest,p);
 assert.equal(stat(path.join(d,'ticket-finality-v7225.profile.json')),null,'Protected store requires v7.225 consumption gate');
 checkStored(d,p,input);
 const claimed_ms=Date.now();active(p,claimed_ms);
 const claim={schema:'palaco.citadel.prospective-claim/1',ticket_sha256:input.external_ticket_sha256,challenge:p.challenge,claimed_ms};
 // Atomic no-clobber claim precedes invocation; never delete it on failure.
 publish(d,file(d,p,'claimed'),claim);
 const observation=O.acquire({directory:journal_directory,history:input.history,challenge:p.challenge});
 const completed_ms=Date.now();active(p,completed_ms);assert.ok(completed_ms>=claimed_ms&&completed_ms-claimed_ms>=observation.elapsed_ms-1,'Local capture time inconsistent');
 const result={schema:'palaco.citadel.prospective-capture/1',ticket_sha256:input.external_ticket_sha256,claim_sha256:hash('claim',claim),completed_ms,observation};
 publish(d,file(d,p,'captured'),result);
 return Object.freeze({result,capture_sha256:hash('capture',result),status:'CAPTURED_REVIEW_ONLY',authorization:'DENY',worker_execution_authorized:false});
}
function closurePayload({input,claim,result,observation_attestation}){
 const p=verifyTicket(input);exact(claim,['schema','ticket_sha256','challenge','claimed_ms']);assert.equal(claim.schema,'palaco.citadel.prospective-claim/1');assert.equal(claim.ticket_sha256,input.external_ticket_sha256);assert.equal(claim.challenge,p.challenge);active(p,claim.claimed_ms);
 exact(result,['schema','ticket_sha256','claim_sha256','completed_ms','observation']);assert.equal(result.schema,'palaco.citadel.prospective-capture/1');assert.equal(result.ticket_sha256,input.external_ticket_sha256);assert.equal(result.claim_sha256,hash('claim',claim),'Claim binding mismatch');active(p,result.completed_ms);assert.ok(result.completed_ms>=claim.claimed_ms,'Capture time rollback');
 const r=O.verifyObservation(observation_attestation);assert.deepEqual(observation_attestation.history,input.history,'Observation journal mismatch');assert.deepEqual(observation_attestation.observation,result.observation,'Captured observation mismatch');assert.equal(observation_attestation.trust.challenge,p.challenge,'Capture challenge mismatch');assert.ok(result.completed_ms-claim.claimed_ms>=result.observation.elapsed_ms-1,'Local capture time inconsistent');
 for(const w of observation_attestation.witnesses){for(const k of [input.observer,...input.time_witnesses])assert.ok(w.id!==k.id&&w.spki_sha256!==k.spki_sha256,'Observation role overlap');}
 return {schema:'palaco.citadel.prospective-closure/1',ticket_sha256:input.external_ticket_sha256,claim_sha256:result.claim_sha256,capture_sha256:hash('capture',result),observation_receipt_sha256:r.receipt_sha256,challenge:p.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function close({directory:dest,input,observation_attestation,receipt,external_receipt_sha256}){
 const p=verifyTicket(input),d=storeFor(dest,p);checkStored(d,p,input);
 const claim=read(d,p,'claimed'),result=read(d,p,'captured'),payload=closurePayload({input,claim,result,observation_attestation});
 exact(receipt,['payload','signatures']);assert.deepEqual(receipt.payload,payload,'Closure payload mismatch');pair('close',input.time_witnesses,payload,receipt.signatures);
 const digest=hash('closure',receipt);assert.ok(hex(external_receipt_sha256)&&digest===external_receipt_sha256,'Independent closure mismatch');
 publish(d,file(d,p,'closed'),receipt);return Object.freeze({status:'CLOSED_REVIEW_ONLY',receipt_sha256:digest,local_single_use_verified:true,trusted_clock_verified:false,physical_capture_order_verified:false,global_single_use_verified:false,authorization:'DENY',worker_execution_authorized:false});
}
function inspect({directory:dest,input}){
 const p=verifyTicket(input),d=storeFor(dest,p);checkStored(d,p,input);
 const present=Object.fromEntries(['claimed','captured','closed'].map(k=>[k,!!stat(file(d,p,k))]));
 assert.ok(!present.captured||present.claimed,'Capture without claim');assert.ok(!present.closed||present.captured,'Closure without capture');
 return Object.freeze({status:present.closed?'CLOSED_PRESENT_UNVERIFIED':present.captured?'CAPTURE_PRESENT_UNVERIFIED':present.claimed?'CONSUMED_NO_CAPTURE':'ISSUED',retry_authorized:false,cleanup_authorized:false,authorization:'DENY'});
}
module.exports=Object.freeze({MAX_WINDOW_MS,MAX_BYTES,storeDigest,ticketPayload,ticketDigest,messageFor,verifyTicket,issue,capture,closurePayload,closureDigest:r=>hash('closure',r),close,inspect});
