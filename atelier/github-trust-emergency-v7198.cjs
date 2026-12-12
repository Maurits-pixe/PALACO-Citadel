'use strict';
// Prospective root rotations only; no operational trust or reviewer release.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const T=require('./github-trust-succession-v7197.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-TRUST-EMERGENCY-V7198\0',MAX_RECORDS=16,MAX_BYTES=1024*1024,LOCK='trust-emergency-v7198.lock';
const ROLES=Object.freeze(['witness','publisher','recovery','custody']);
const hash=(kind,x)=>crypto.createHash('sha256').update(DOMAIN+kind+'\0'+JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain root succession record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected root succession fields');}
const active=r=>r.members.filter(m=>!m.revoked);
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Root overlaps historical role');}
function start(base,external_base_head_sha256){
 const s=T.verifiedSnapshot(base);
 assert.ok(hex(external_base_head_sha256)&&s.head===external_base_head_sha256,'Independent base head mismatch');
 const genesis=hash('genesis',{base_head_sha256:s.head,stage_head_sha256:s.stageHead,root_roster_sha256:rosterDigest(s.root),assessor_roster_sha256:rosterDigest(s.assessor)});
 return {...s,head:genesis,genesis,baseHead:s.head,position:0,used:new Set(s.used),spent:new Set(s.spent),restricted:new Set(),rootRotations:0,assessorRotations:0,emergencies:0,signatures:0};
}
function genesisFor(base,external_base_head_sha256){return start(base,external_base_head_sha256).genesis;}
function prepare(s,change,challenge){
 assert.ok(s.position<MAX_RECORDS,'Root succession record budget');
 assert.ok(hex(challenge)&&!s.used.has(challenge),'Invalid or replayed root challenge');
 assert.ok(change&&['ROTATE','EMERGENCY'].includes(change.kind),'Unknown trust change');
 const emergency=change.kind==='EMERGENCY';
 exact(change,emergency?['kind','role','roster','approval','incident']:['kind','role','roster','approval']);
 assert.ok(['root','assessor'].includes(change.role),'Unknown trust role');exact(change.approval,['id','evidence_sha256']);
 assert.ok(id(change.approval.id)&&hex(change.approval.evidence_sha256)&&!s.spent.has(change.approval.id),'Invalid or replayed approval');
 const peerRole=change.role==='root'?'assessor':'root',prior=s[change.role],peer=s[peerRole];
 assert.ok(!s.restricted.has(peerRole),'Restricted peer cannot authorize succession');
 transitionPayload(prior,change.roster);
 const ids=new Set(prior.members.map(m=>m.id));assert.ok(change.roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New signer already revoked');
 separate(change.roster.members,[...s.other,...peer.members]);
 let incident=null;
 if(emergency){
  incident=change.incident;exact(incident,['id','evidence_sha256','reason','affected_ids']);
  assert.ok(id(incident.id)&&hex(incident.evidence_sha256)&&incident.id!==change.approval.id&&!s.spent.has(incident.id),'Invalid or replayed incident');
  assert.ok(['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid incident reason');
  const affected=active(prior).filter(m=>change.roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
  assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires new revocation');
  assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
 }
 return {schema:'palaco.citadel.trust-emergency/1',kind:change.kind,role:change.role,base_head_sha256:s.baseHead,position:s.position+1,previous_sha256:s.head,genesis_sha256:s.genesis,stage_head_sha256:s.stageHead,
 previous_root_roster_sha256:rosterDigest(s.root),previous_assessor_roster_sha256:rosterDigest(s.assessor),next_roster:change.roster,
 role_roster_sha256:Object.fromEntries(ROLES.map(k=>[k,rosterDigest(s.rosters[k])])),approval:change.approval,incident,restricted_roles:['root','assessor'].filter(k=>s.restricted.has(k)),challenge,
 reviewer_quarantined:true,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(role,p){
 assert.ok(['root-outgoing','root-incoming','assessor-outgoing','assessor-incoming','root-consent','assessor-consent','emergency-root-incoming','emergency-assessor-incoming','emergency-root-consent','emergency-assessor-consent',...ROLES.flatMap(k=>['consent-'+k,'emergency-consent-'+k])].includes(role),'Invalid signing role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Root succession signature rejected');}
}
function recordDigest(r){return hash('record',r);}
function advance(s,r,challenge,approval,incidentAnchor){
 exact(r,['change','payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Record byte budget');
 const p=prepare(s,r.change,challenge);assert.deepEqual(r.payload,p,'Root succession payload mismatch');
 exact(approval,['id','evidence_sha256']);assert.deepEqual(approval,r.change.approval,'Independent approval anchor mismatch');
 const role=r.change.role,peer=role==='root'?'assessor':'root',emergency=r.change.kind==='EMERGENCY',prefix=emergency?'emergency-':'';
 if(emergency){
  exact(incidentAnchor,['id','evidence_sha256']);
  assert.deepEqual(incidentAnchor,{id:r.change.incident.id,evidence_sha256:r.change.incident.evidence_sha256},'Independent incident anchor mismatch');
 }else assert.equal(incidentAnchor,null,'Unexpected incident anchor');
 const required=[prefix+role+'-incoming',prefix+peer+'-consent',...ROLES.map(k=>prefix+'consent-'+k)];
 if(!emergency)required.push(role+'-outgoing');
 exact(r.signatures,required);
 if(!emergency)pair(active(s[role]),role+'-outgoing',p,r.signatures[role+'-outgoing']);
 pair(active(r.change.roster),prefix+role+'-incoming',p,r.signatures[prefix+role+'-incoming']);
 pair(active(s[peer]),prefix+peer+'-consent',p,r.signatures[prefix+peer+'-consent']);
 for(const k of ROLES)pair(active(s.rosters[k]),prefix+'consent-'+k,p,r.signatures[prefix+'consent-'+k]);
 return {...s,head:recordDigest(r),position:s.position+1,[role]:r.change.roster,used:new Set([...s.used,challenge]),
 spent:new Set([...s.spent,approval.id,...(emergency?[r.change.incident.id]:[])]),restricted:new Set([...s.restricted,...(emergency?[role]:[])]),
 rootRotations:s.rootRotations+(!emergency&&role==='root'?1:0),assessorRotations:s.assessorRotations+(!emergency&&role==='assessor'?1:0),emergencies:s.emergencies+(emergency?1:0),signatures:s.signatures+2*required.length};
}
function replay({base,external_base_head_sha256,records,pins,external_challenges,external_approvals,external_incidents,external_observations}){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(pins[k])),'Independent root history pins required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Record budget');
 assert.ok(Array.isArray(external_challenges)&&external_challenges.length===records.length&&external_challenges.every(hex),'Challenge count mismatch');
 assert.ok(Array.isArray(external_approvals)&&external_approvals.length===records.length,'Approval count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 assert.ok(Array.isArray(external_incidents)&&external_incidents.length===records.length,'Incident anchor count mismatch');
 let s=start(base,external_base_head_sha256);assert.equal(s.head,pins.genesis_sha256,'Genesis mismatch');
 const states=[],heads=[s.head];
 for(let i=0;i<records.length;i++){states.push(s);s=advance(s,records[i],external_challenges[i],external_approvals[i],external_incidents[i]);heads.push(s.head);}
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads[pins.floor_position],pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const r of external_observations){const p=r?.payload?.position;assert.ok(Number.isSafeInteger(p)&&p>=1&&p<=records.length,'Future observation');
  advance(states[p-1],r,external_challenges[p-1],external_approvals[p-1],external_incidents[p-1]);assert.deepEqual(r,records[p-1],'Conflicting signed root observation');}
 return s;
}
function proposal({input,change,challenge}){return prepare(replay(input),change,challenge);}
function verifyHistory(input){
 const s=replay(input);return Object.freeze({schema:'palaco.citadel.verified-trust-emergency/1',position:s.position,head_sha256:s.head,root_revision:s.root.revision,assessor_revision:s.assessor.revision,root_rotations:s.rootRotations,assessor_rotations:s.assessorRotations,
 root_roster_sha256:rosterDigest(s.root),assessor_roster_sha256:rosterDigest(s.assessor),revoked_assessor_ids:Object.freeze(s.assessor.members.filter(m=>m.revoked).map(m=>m.id)),revoked_root_ids:Object.freeze(s.root.members.filter(m=>m.revoked).map(m=>m.id)),signatures_verified:s.signatures,emergency_transitions:s.emergencies,restricted_roles:Object.freeze(['root','assessor'].filter(k=>s.restricted.has(k))),incident_truth_verified:false,
 reviewer_quarantined:true,reviewer_requalification_approved:false,approval_truth_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,
 operational_authority_activated:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
// A detached snapshot is evidence only after full replay with independent pins.
function verifiedSnapshot(input){
 const s=replay(input),causes={};
 for(const r of input.records)if(r.change.kind==='EMERGENCY')causes[r.change.role]={incident_id:r.change.incident.id,incident_sha256:r.change.incident.evidence_sha256,recovery_record_sha256:recordDigest(r)};
 assert.deepEqual(Object.keys(causes).sort(),[...s.restricted].sort(),'Restriction causes mismatch');
 return structuredClone({head:s.head,root:s.root,assessor:s.assessor,other:s.other,rosters:s.rosters,stageHead:s.stageHead,used:[...s.used],spent:[...s.spent],restricted:[...s.restricted],causes});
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









const name=i=>'trust-emergency-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('trust-emergency-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Record budget');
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
  fs.writeFileSync(fd,'PALACO v7.198 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  for(const k of ['base','external_base_head_sha256'])assert.deepEqual(trust[k],previous_trust[k],'Base trust changed');
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Floor changed');
  for(const k of ['external_challenges','external_approvals','external_incidents'])assert.deepEqual(trust[k].slice(0,old.length),previous_trust[k],'External evidence prefix changed');
  const all=[...old,record],r=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.trust-emergency-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  assert.ok(raw.length<=MAX_BYTES,'Record byte budget');
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');
  success=true;return Object.freeze({...r,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_RECORDS,genesisFor,proposal,messageFor,recordDigest,verifyHistory,verifiedSnapshot,append,recover};
