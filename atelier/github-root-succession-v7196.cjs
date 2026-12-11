'use strict';
// Prospective root rotations only; no operational trust or reviewer release.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const T=require('./github-root-registry-v7195.cjs'),S=require('./github-reviewer-succession-v7193.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-ROOT-SUCCESSION-V7196\0',MAX_RECORDS=16,MAX_BYTES=1024*1024,LOCK='root-succession-v7196.lock';
const ROLES=Object.freeze(['witness','publisher','recovery','custody']);
const hash=(kind,x)=>crypto.createHash('sha256').update(DOMAIN+kind+'\0'+JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain root succession record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected root succession fields');}
const active=r=>r.members.filter(m=>!m.revoked);
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Root overlaps historical role');}
function start(base,stage_pins){
 const records=T.recordsFor(base,3);
 assert.ok(Array.isArray(stage_pins)&&stage_pins.length===3&&stage_pins.every(hex),'Independent stage pins required');
 assert.deepEqual(records.map(T.stageDigest),stage_pins,'Stage digest mismatch');
 const e=base.emergency,s=S.verifiedSnapshot(e.base);
 const roster={revision:1,members:e.roots.map(m=>({...m,revoked:false}))};
 const other=[...s.roles,...s.reviewers.members,...e.next_reviewers.members,...base.assessors,...ROLES.flatMap(k=>s.rosters[k].members)];
 rosterDigest(roster);separate(roster.members,other);assert.equal(s.restricted_roles.length,0,'Restricted roles block root succession');
 const genesis=hash('genesis',{stage_pins,root_roster_sha256:rosterDigest(roster),assessor_roster_sha256:governanceDigest(base.assessors)});
 return {head:genesis,genesis,position:0,roster,other,rosters:s.rosters,assessors:base.assessors,stageHead:stage_pins[2],
 used:new Set([...s.used_challenges,e.enrollment_challenge,e.emergency_challenge,base.challenge]),
 spent:new Set([...s.spent_incident_ids,...s.used_review_ids,e.incident.id,base.review.id]),approvals:0};
}
function genesisFor(base,stage_pins){return start(base,stage_pins).genesis;}
function prepare(s,change,challenge){
 assert.ok(s.position<MAX_RECORDS,'Root succession record budget');
 assert.ok(hex(challenge)&&!s.used.has(challenge),'Invalid or replayed root challenge');
 exact(change,['roster','approval']);exact(change.approval,['id','evidence_sha256']);
 assert.ok(id(change.approval.id)&&hex(change.approval.evidence_sha256)&&!s.spent.has(change.approval.id),'Invalid or replayed approval');
 transitionPayload(s.roster,change.roster);
 const ids=new Set(s.roster.members.map(m=>m.id));assert.ok(change.roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New root already revoked');
 separate(change.roster.members,s.other);
 return {schema:'palaco.citadel.root-succession/1',position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,stage_head_sha256:s.stageHead,
 previous_root_roster_sha256:rosterDigest(s.roster),next_root_roster:change.roster,assessor_roster_sha256:governanceDigest(s.assessors),
 role_roster_sha256:Object.fromEntries(ROLES.map(k=>[k,rosterDigest(s.rosters[k])])),approval:change.approval,challenge,
 reviewer_quarantined:true,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(role,p){
 assert.ok(['root-outgoing','root-incoming','assessor',...ROLES.map(k=>'consent-'+k)].includes(role),'Invalid signing role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Root succession signature rejected');}
}
function recordDigest(r){return hash('record',r);}
function advance(s,r,challenge,approval){
 exact(r,['change','payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Record byte budget');
 const p=prepare(s,r.change,challenge);assert.deepEqual(r.payload,p,'Root succession payload mismatch');
 exact(approval,['id','evidence_sha256']);assert.deepEqual(approval,r.change.approval,'Independent approval anchor mismatch');
 exact(r.signatures,['root-outgoing','root-incoming','assessor',...ROLES.map(k=>'consent-'+k)]);
 pair(active(s.roster),'root-outgoing',p,r.signatures['root-outgoing']);pair(active(r.change.roster),'root-incoming',p,r.signatures['root-incoming']);
 pair(s.assessors,'assessor',p,r.signatures.assessor);
 for(const k of ROLES)pair(active(s.rosters[k]),'consent-'+k,p,r.signatures['consent-'+k]);
 return {...s,head:recordDigest(r),position:s.position+1,roster:r.change.roster,used:new Set([...s.used,challenge]),spent:new Set([...s.spent,approval.id]),approvals:s.approvals+1};
}
function replay({base,stage_pins,records,pins,external_challenges,external_approvals,external_observations}){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(pins[k])),'Independent root history pins required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Record budget');
 assert.ok(Array.isArray(external_challenges)&&external_challenges.length===records.length&&external_challenges.every(hex),'Challenge count mismatch');
 assert.ok(Array.isArray(external_approvals)&&external_approvals.length===records.length,'Approval count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 let s=start(base,stage_pins);assert.equal(s.head,pins.genesis_sha256,'Genesis mismatch');
 const states=[],heads=[s.head];
 for(let i=0;i<records.length;i++){states.push(s);s=advance(s,records[i],external_challenges[i],external_approvals[i]);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const r of external_observations){const p=r?.payload?.position;assert.ok(Number.isSafeInteger(p)&&p>=1&&p<=records.length,'Future observation');
  advance(states[p-1],r,external_challenges[p-1],external_approvals[p-1]);assert.deepEqual(r,records[p-1],'Conflicting signed root observation');}
 return s;
}
function proposal({input,change,challenge}){return prepare(replay(input),change,challenge);}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-root-succession/1',position:s.position,head_sha256:s.head,root_revision:s.roster.revision,
 root_roster_sha256:rosterDigest(s.roster),revoked_root_ids:Object.freeze(s.roster.members.filter(m=>m.revoked).map(m=>m.id)),signatures_verified:14*s.position,
 reviewer_quarantined:true,reviewer_requalification_approved:false,approval_truth_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,
 operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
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









const name=i=>'root-succession-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('root-succession-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Record budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected root file');const bytes=readExact(path.join(dir,n),MAX_BYTES);
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact root encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid root lock');
 const r=verifyHistory({...trust,records:readRecords(dir)}),after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid root lock');
 return Object.freeze({...r,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.196 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  for(const k of ['base','stage_pins'])assert.deepEqual(trust[k],previous_trust[k],'Base trust changed');
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  for(const k of ['external_challenges','external_approvals'])assert.deepEqual(trust[k].slice(0,old.length),previous_trust[k],'External evidence prefix changed');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.root-succession-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_RECORDS,genesisFor,proposal,messageFor,recordDigest,verifyHistory,append,recover};
