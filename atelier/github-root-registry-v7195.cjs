'use strict';
// Exact three-stage local evidence register; not an operational authority service.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const E=require('./github-reviewer-emergency-v7194.cjs'),S=require('./github-reviewer-succession-v7193.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-ROOT-REGISTRY-V7195\0',MAX_BYTES=4*1024*1024,LOCK='root-registry-v7195.lock';
const ROLES=Object.freeze(['witness','publisher','recovery','custody']);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain root registry record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected root registry fields');}
const active=r=>r.members.filter(m=>!m.revoked);
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Assessor overlaps historical role');}
function prepare(input){
 const e=input.emergency,r=E.verifyEmergency(e),s=S.verifiedSnapshot(e.base);
 assert.equal(governanceDigest(input.assessors),input.external_assessor_roster_sha256,'Independent assessor roster anchor mismatch');
 separate(input.assessors,[...s.roles,...s.reviewers.members,...e.next_reviewers.members,...e.roots,...ROLES.flatMap(k=>s.rosters[k].members)]);
 const review=input.review;exact(review,['id','evidence_sha256']);assert.ok(id(review.id)&&hex(review.evidence_sha256),'Invalid review evidence');
 assert.ok(!s.used_review_ids.includes(review.id)&&!s.spent_incident_ids.includes(review.id)&&review.id!==e.incident.id,'Review identity replay');
 exact(input.external_review,['id','evidence_sha256']);assert.deepEqual(input.external_review,review,'Independent review anchor mismatch');
 const challenge=input.challenge;
 assert.ok(hex(challenge)&&![...s.used_challenges,e.enrollment_challenge,e.emergency_challenge].includes(challenge),'Invalid or replayed review challenge');
 const payload={schema:'palaco.citadel.reviewer-requalification-evidence/1',base_head_sha256:r.base_head_sha256,enrollment_sha256:r.enrollment_sha256,
 emergency_receipt_sha256:r.receipt_sha256,incident_id:e.incident.id,incident_sha256:e.incident.evidence_sha256,
 reviewer_revision:e.next_reviewers.revision,reviewer_roster_sha256:rosterDigest(e.next_reviewers),root_roster_sha256:governanceDigest(e.roots),
 assessor_roster_sha256:governanceDigest(input.assessors),role_roster_sha256:Object.fromEntries(ROLES.map(k=>[k,rosterDigest(s.rosters[k])])),
 review,challenge,scope:'REVIEW_ONLY',operational_authority_activated:false,authorization:'DENY',release_approved:false};
 return {s,r,payload};
}
function payloadFor(input){return prepare(input).payload;}
function messageFor(role,p){
 assert.ok(['assessor','reviewer-possession','root-confirmation',...ROLES.map(k=>'consent-'+k)].includes(role),'Invalid requalification signing role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Requalification signature rejected');}
}
function receiptDigest(r){return hash('review-receipt',r);}
function verifyRequalification(input){
 const {s,r,payload:p}=prepare(input),a=input.receipt,e=input.emergency;
 exact(a,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(a))<=MAX_BYTES,'Receipt byte budget');assert.deepEqual(a.payload,p,'Requalification payload mismatch');
 exact(a.signatures,['assessor','reviewer-possession','root-confirmation',...ROLES.map(k=>'consent-'+k)]);
 pair(input.assessors,'assessor',p,a.signatures.assessor);pair(active(e.next_reviewers),'reviewer-possession',p,a.signatures['reviewer-possession']);pair(e.roots,'root-confirmation',p,a.signatures['root-confirmation']);
 for(const k of ROLES)pair(active(s.rosters[k]),'consent-'+k,p,a.signatures['consent-'+k]);
 const digest=receiptDigest(a);assert.ok(hex(input.external_receipt_sha256)&&digest===input.external_receipt_sha256,'Independent requalification receipt mismatch');
 assert.ok(Array.isArray(input.external_observations)&&input.external_observations.length<=128,'Observation budget');
 for(const o of input.external_observations){assert.ok(Buffer.byteLength(JSON.stringify(o))<=MAX_BYTES,'Observation byte budget');assert.deepEqual(o,a,'Conflicting requalification observation');}
 return Object.freeze({schema:'palaco.citadel.verified-reviewer-requalification-evidence/1',base_head_sha256:r.base_head_sha256,enrollment_sha256:r.enrollment_sha256,
 emergency_receipt_sha256:r.receipt_sha256,receipt_sha256:digest,reviewer_revision:r.reviewer_revision,revoked_reviewer_ids:r.revoked_reviewer_ids,
 signatures_verified:14,requalification_evidence_verified:true,reviewer_quarantined:true,reviewer_requalification_approved:false,review_truth_verified:false,
 prior_enrollment_time_verified:false,external_anchor_persistence_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
function recordsFor(input,stage){
 assert.ok(Number.isInteger(stage)&&stage>=1&&stage<=3,'Invalid registry stage');
 const e=input.emergency,a=E.verifyEnrollmentEvidence(e);
 const records=[{schema:'palaco.citadel.root-registry-stage/1',stage:1,previous_sha256:null,base_head_sha256:a.base_head_sha256,roots:e.roots,enrollment:e.enrollment}];
 if(stage>=2){const r=E.verifyEmergency(e);records.push({schema:'palaco.citadel.root-registry-stage/1',stage:2,previous_sha256:hash('stage',records[0]),incident:e.incident,next_reviewers:e.next_reviewers,receipt:e.receipt});assert.equal(r.enrollment_sha256,a.enrollment_sha256);}
 if(stage===3){verifyRequalification(input);records.push({schema:'palaco.citadel.root-registry-stage/1',stage:3,previous_sha256:hash('stage',records[1]),assessors:input.assessors,receipt:input.receipt});}
 return records;
}
function stageDigest(record){return hash('stage',record);}
function directory(d){
 assert.equal(typeof d,'string');assert.ok(fs.constants.O_NOFOLLOW,'POSIX storage required');
 const p=path.resolve(d),s=fs.lstatSync(p);assert.ok(s.isDirectory()&&!s.isSymbolicLink(),'Invalid private directory');return fs.realpathSync(p);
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








const name=i=>'root-registry-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('root-registry-')&&n!==LOCK).sort();assert.ok(names.length<=3,'Registry stage budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected registry file');const bytes=readExact(path.join(dir,n),MAX_BYTES);
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact registry encoding');return r;});
}
function checked(input,stage,pins){
 const records=recordsFor(input,stage);assert.ok(Array.isArray(pins)&&pins.length===stage&&pins.every(hex),'Independent stage pins required');
 for(let i=0;i<stage;i++)assert.equal(stageDigest(records[i]),pins[i],'Stage digest mismatch');return records;
}
function report(records,lock){return Object.freeze({schema:'palaco.citadel.verified-root-registry/1',stage:records.length,head_sha256:stageDigest(records.at(-1)),writer_lock_present:lock,
 requalification_evidence_verified:records.length===3,reviewer_quarantined:true,reviewer_requalification_approved:false,external_anchor_persistence_verified:false,
 operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});}
function recover({directory:dest,input,stage,pins}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid registry lock');
 const expected=checked(input,stage,pins);assert.deepEqual(readRecords(dir),expected,'Registry history mismatch');
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid registry lock');return report(expected,!!(before||after));
}
function publish({directory:dest,input,stage,pins}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.195 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const expected=checked(input,stage,pins),prior=readRecords(dir);assert.deepEqual(prior,expected.slice(0,-1),'Exact predecessor stage required');
  const raw=Buffer.from(JSON.stringify(expected.at(-1)));assert.ok(raw.length<=MAX_BYTES,'Registry byte budget');
  const temp=path.join(dir,'.root-registry-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(stage));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),expected,'Published records differ');
  success=true;return report(expected,false);
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,payloadFor,messageFor,receiptDigest,verifyRequalification,recordsFor,stageDigest,publish,recover};
