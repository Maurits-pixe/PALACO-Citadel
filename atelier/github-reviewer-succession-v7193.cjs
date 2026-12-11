'use strict';
// Unified prospective four-role continuation; old signed evidence is never rewritten.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const Q=require('./github-requalification-v7192.cjs'),M=require('./github-unified-emergency-v7191.cjs'),L=require('./github-authority-event-ledger-v7184.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-REVIEWER-SUCCESSION-V7193\0',MAX_RECORDS=32,MAX_BYTES=1024*1024,LOCK='reviewer-succession-v7193.lock';
const ROLES=Object.freeze(['witness','publisher','recovery','custody']);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain unified record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected unified fields');}
const active=r=>r.members.filter(m=>!m.revoked),full=w=>({revision:1,members:w.map(m=>({...m,revoked:false}))});
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Unified signer overlaps historical role');}
function genesisFor(base){const r=Q.verifyHistory(base);return hash('genesis',{base_head_sha256:r.head_sha256,base_event_head_sha256:r.event_head_sha256,base_event_position:r.event_position,reviewer_roster_sha256:rosterDigest(full(base.reviewers))});}
function start(base,history){
 const b=Q.verifyHistory(base),a=base.history,trace=L.checkpointTrace(history);
 for(const k of ['migration_input','genesis'])assert.deepEqual(history[k],a[k],'Event trust changed');
 assert.equal(history.pins.genesis_sha256,a.pins.genesis_sha256,'Event genesis changed');
 assert.ok(history.pins.floor_position>=a.pins.floor_position,'Event floor regression');
 if(history.pins.floor_position===a.pins.floor_position)assert.equal(history.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
 assert.ok(history.events.length>=a.events.length,'Event prefix truncated');
 assert.deepEqual(history.events.slice(0,a.events.length),a.events,'Event prefix changed');
 assert.deepEqual(history.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
 const mbase=base.base,u=mbase.base,k=u.base,r=k.base,d=r.base,p=d.base;
 const rosters={witness:full(p.base.roster),publisher:full(p.publishers),recovery:full(r.recovery),custody:full(k.custodians)};
 for(const e of p.records)if(e.change.kind==='ROTATION')rosters.witness=e.change.roster;
 for(const e of [...d.records,...r.records,...k.records]){
  if(['PUBLISHER_ROTATION','EMERGENCY_PUBLISHER'].includes(e.change.kind))rosters.publisher=e.change.roster;
  if(e.change.kind==='WITNESS_ROTATION')rosters.witness=e.change.roster;
  if(e.change.kind==='RECOVERY_ROTATION')rosters.recovery=e.change.roster;
 }
 for(const e of u.records){
  if(e.change.kind==='ROTATE')rosters[e.change.role]=e.change.roster;
  if(e.change.kind==='EMERGENCY_PUBLISHER')rosters.publisher=e.change.roster;
 }
 const restrictions=new Map();
 for(const e of mbase.records){
  if(e.change.kind==='ROTATE'||e.change.kind==='EMERGENCY')rosters[e.change.role]=e.change.roster;
  if(e.change.kind==='EMERGENCY')restrictions.set(e.change.role,{incident_id:e.change.incident.id,incident_sha256:e.change.incident.evidence_sha256,recovery_record_sha256:M.recordDigest(e)});
 }
 for(const e of base.records){
  if(e.change.kind==='ROTATE'||e.change.kind==='EMERGENCY')rosters[e.change.role]=e.change.roster;
  if(e.change.kind==='EMERGENCY')restrictions.set(e.change.role,{incident_id:e.change.incident.id,incident_sha256:e.change.incident.evidence_sha256,recovery_record_sha256:Q.recordDigest(e)});
  if(e.change.kind==='REQUALIFY')restrictions.delete(e.change.role);
 }
 assert.deepEqual(ROLES.filter(k=>restrictions.has(k)),b.emergency_restricted_roles,'Inherited restriction mismatch');
 const reviewers=full(base.reviewers);rosterDigest(reviewers);separate(reviewers.members,[...trace.roles,...ROLES.flatMap(k=>rosters[k].members)]);
 for(let i=0;i<ROLES.length;i++){const m=rosters[ROLES[i]];rosterDigest(m);separate(m.members,[...trace.roles,...ROLES.slice(0,i).flatMap(k=>rosters[k].members)]);}
 let n=0;const contexts=trace.reports.map((report,i)=>{if(history.events[i].change.kind==='EMERGENCY')n++;return {report,trust_sha256:hash('trust-prefix',history.external_emergency_trust.slice(0,n))};});
 return {head:hash('genesis',{base_head_sha256:b.head_sha256,base_event_head_sha256:b.event_head_sha256,base_event_position:b.event_position,reviewer_roster_sha256:rosterDigest(reviewers)}),baseHead:b.head_sha256,
 eventGenesis:history.pins.genesis_sha256,eventHead:b.event_head_sha256,eventPosition:b.event_position,position:0,rosters,roles:trace.roles,contexts,
 used:new Set([...p.external_challenges,...d.external_challenges,...r.external_challenges,...k.external_challenges,...u.external_challenges,...mbase.external_challenges,...base.external_challenges]),spent:new Set(b.spent_incident_ids),emergencyRoles:new Set(b.emergency_restricted_roles),restrictions,reviewers,reviewIds:new Set(b.used_review_ids),newReviews:0,reviewerRotations:0,requalifications:0,newIncidents:0,rotations:0,emergencies:0,checkpoints:0,signatures:0};
}
function prepare(s,change,challenge){
 assert.ok(s.position<MAX_RECORDS,'Record budget');assert.ok(hex(challenge)&&!s.used.has(challenge),'Invalid or replayed challenge');
 assert.ok(change&&['ROTATE','EMERGENCY','CHECKPOINT','REQUALIFY','REVIEWER_ROTATION'].includes(change.kind),'Invalid unified change');
 let next={...s,rosters:{...s.rosters}},transition,policy={};
 if(change.kind==='CHECKPOINT'){
  exact(change,['kind']);const c=s.contexts[s.eventPosition];assert.ok(c,'No next event to checkpoint');
  next.eventPosition++;next.eventHead=c.report.head_sha256;next.checkpoints++;
  transition={event_position:next.eventPosition,event_head_sha256:next.eventHead,verified_report_sha256:hash('report',c.report),emergency_trust_sha256:c.trust_sha256};
  policy={'checkpoint-witness':s.rosters.witness,'checkpoint-publisher':s.rosters.publisher};
 }else if(change.kind==='REVIEWER_ROTATION'){
  exact(change,['kind','roster']);assert.equal(s.emergencyRoles.size,0,'Restricted roles cannot authorize reviewer succession');
  transitionPayload(s.reviewers,change.roster);const ids=new Set(s.reviewers.members.map(m=>m.id));
  assert.ok(change.roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New reviewer already revoked');
  separate(change.roster.members,[...s.roles,...ROLES.flatMap(k=>s.rosters[k].members)]);
  transition={roster:change.roster};next.reviewers=change.roster;next.reviewerRotations++;
  policy={'reviewer-outgoing':s.reviewers,'reviewer-incoming':next.reviewers};
  for(const k of ROLES)policy['reviewer-consent-'+k]=s.rosters[k];
 }else if(change.kind==='REQUALIFY'){
  exact(change,['kind','role','review']);const role=change.role;
  assert.ok(ROLES.includes(role)&&s.emergencyRoles.has(role),'Role is not emergency restricted');
  const review=change.review;exact(review,['id','evidence_sha256','incident_id','recovery_record_sha256','roster_sha256']);
  assert.ok(id(review.id)&&hex(review.evidence_sha256)&&!s.reviewIds.has(review.id),'Invalid or replayed review');
  const cause=s.restrictions.get(role);assert.ok(cause,'Missing historical restriction');
  assert.equal(review.incident_id,cause.incident_id,'Review incident mismatch');
  assert.equal(review.recovery_record_sha256,cause.recovery_record_sha256,'Review recovery record mismatch');
  assert.equal(review.roster_sha256,rosterDigest(s.rosters[role]),'Review current roster mismatch');
  transition={role,review,incident_sha256:cause.incident_sha256};
  next.emergencyRoles=new Set([...s.emergencyRoles].filter(k=>k!==role));next.restrictions=new Map(s.restrictions);next.restrictions.delete(role);
  next.reviewIds=new Set([...s.reviewIds,review.id]);next.requalifications++;next.newReviews++;
  policy={'independent-review':s.reviewers,['requalify-possession-'+role]:s.rosters[role]};
  for(const k of ROLES)if(k!==role){assert.ok(!s.emergencyRoles.has(k),'Restricted role cannot approve requalification');policy['requalify-consent-'+k]=s.rosters[k];}
 }else{
  const emergency=change.kind==='EMERGENCY';exact(change,emergency?['kind','role','roster','incident']:['kind','role','roster']);
  const role=change.role;assert.ok(ROLES.includes(role),'Unknown rotation role');
  const old=s.rosters[role];transitionPayload(old,change.roster);const ids=new Set(old.members.map(m=>m.id));
  assert.ok(change.roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New signer already revoked');
  separate(change.roster.members,[...s.roles,...s.reviewers.members,...ROLES.filter(k=>k!==role).flatMap(k=>s.rosters[k].members)]);
  next.rosters[role]=change.roster;transition={role,roster:change.roster};
  if(emergency){
   const incident=change.incident;exact(incident,['id','evidence_sha256','reason','affected_ids']);
   assert.ok(id(incident.id)&&hex(incident.evidence_sha256),'Invalid incident anchor');assert.ok(['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid incident reason');
   assert.ok(!s.spent.has(incident.id),'Incident replay');
   const affected=old.members.filter(m=>!m.revoked&&change.roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
   assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires new revocation');assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
   transition={...transition,incident};next.spent=new Set([...s.spent,incident.id]);next.newIncidents++;next.emergencies++;
   // No role recovered through emergency in this suffix may authorize a different role's emergency.
   // Ordinary rotation deliberately cannot clear the restriction.
   for(const k of ROLES)if(k!==role)assert.ok(!s.emergencyRoles.has(k),'Circular emergency authorization prohibited');
   next.emergencyRoles=new Set([...s.emergencyRoles,role]);
   policy={['emergency-incoming-'+role]:next.rosters[role]};
   for(const k of ROLES)if(k!==role)policy['emergency-consent-'+k]=s.rosters[k];
  }else{
   next.rotations++;policy={['outgoing-'+role]:old,['incoming-'+role]:change.roster};
   for(const k of ROLES)if(k!==role&&k!=='custody')policy['consent-'+k]=s.rosters[k];
  }
 }
 const payload={schema:'palaco.citadel.reviewer-succession-event/1',kind:change.kind,position:s.position+1,previous_sha256:s.head,base_head_sha256:s.baseHead,
 event_genesis_sha256:s.eventGenesis,previous_event_position:s.eventPosition,previous_event_head_sha256:s.eventHead,
 roster_sha256:Object.fromEntries(ROLES.map(k=>[k,rosterDigest(s.rosters[k])])),reviewer_roster_sha256:rosterDigest(s.reviewers),reviewer_revision:s.reviewers.revision,emergency_restricted_roles:ROLES.filter(k=>s.emergencyRoles.has(k)),challenge,transition,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 return {next,payload,policy};
}
function messageFor(role,p){
 assert.ok(['checkpoint-witness','checkpoint-publisher','custody-anchor','independent-review','reviewer-outgoing','reviewer-incoming',...ROLES.flatMap(k=>['outgoing-'+k,'incoming-'+k,'consent-'+k,'emergency-incoming-'+k,'emergency-consent-'+k,'requalify-possession-'+k,'requalify-consent-'+k,'reviewer-consent-'+k])].includes(role),'Invalid role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(roster,role,p,sigs){
 const members=active(roster);assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Unified signature rejected');}
}
function anchorPayload({payload,signatures}){
 const next=['ROTATE','EMERGENCY'].includes(payload.kind)&&payload.transition.role==='custody'?rosterDigest(payload.transition.roster):payload.roster_sha256.custody;
 return {schema:'palaco.citadel.reviewer-succession-anchor/1',position:payload.position,previous_sha256:payload.previous_sha256,base_head_sha256:payload.base_head_sha256,
 event_sha256:hash('signed-event',{payload,signatures}),custody_roster_sha256:next,challenge:payload.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function recordDigest(r){return hash('record',r);}
function verifyRecord(s,r,challenge,anchors,reviews){
 exact(r,['change','payload','signatures','anchor']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Record byte budget');
 const {next,payload:p,policy}=prepare(s,r.change,challenge);assert.deepEqual(r.payload,p,'Unified payload mismatch');
 if(r.change.kind==='EMERGENCY')assert.equal(anchors.get(r.change.incident.id),r.change.incident.evidence_sha256,'Independent incident anchor mismatch');
 if(r.change.kind==='REQUALIFY')assert.equal(reviews.get(r.change.review.id),r.change.review.evidence_sha256,'Independent review anchor mismatch');
 exact(r.signatures,Object.keys(policy));for(const role of Object.keys(policy))pair(policy[role],role,p,r.signatures[role]);
 exact(r.anchor,['payload','signatures']);const a=anchorPayload({payload:p,signatures:r.signatures});assert.deepEqual(r.anchor.payload,a,'Anchor payload mismatch');
 pair(next.rosters.custody,'custody-anchor',a,r.anchor.signatures);
 if(r.change.kind==='EMERGENCY'){next.restrictions=new Map(s.restrictions);next.restrictions.set(r.change.role,{incident_id:r.change.incident.id,incident_sha256:r.change.incident.evidence_sha256,recovery_record_sha256:recordDigest(r)});}
 next.signatures=s.signatures+2*Object.keys(policy).length+2;next.used=new Set([...s.used,challenge]);next.head=recordDigest(r);next.position=s.position+1;return next;
}
function replay({base,history,records,pins,external_challenges,external_incidents,external_reviews,external_observations},complete){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256','reviewer_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(pins[k])),'Independent anchors required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Record count budget');
 assert.ok(Array.isArray(external_challenges)&&external_challenges.length===records.length&&external_challenges.every(hex),'External challenge count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 assert.ok(Array.isArray(external_incidents)&&external_incidents.length<=MAX_RECORDS,'Incident anchor budget');
 const anchors=new Map();for(const a of external_incidents){exact(a,['id','evidence_sha256']);assert.ok(id(a.id)&&hex(a.evidence_sha256)&&!anchors.has(a.id),'Invalid or duplicate incident anchor');anchors.set(a.id,a.evidence_sha256);}
 assert.equal(rosterDigest(full(base.reviewers)),pins.reviewer_roster_sha256,'Initial reviewer roster anchor mismatch');
 assert.ok(Array.isArray(external_reviews)&&external_reviews.length<=MAX_RECORDS,'Review anchor budget');
 const reviews=new Map();for(const a of external_reviews){exact(a,['id','evidence_sha256']);assert.ok(id(a.id)&&hex(a.evidence_sha256)&&!reviews.has(a.id),'Invalid or duplicate review anchor');reviews.set(a.id,a.evidence_sha256);}
 let s=start(base,history);assert.equal(s.head,pins.genesis_sha256,'Genesis mismatch');const heads=new Map([[0,s.head]]),states=[];
 for(let i=0;i<records.length;i++){states.push(s);s=verifyRecord(s,records[i],external_challenges[i],anchors,reviews);heads.set(i+1,s.head);}
 assert.equal(s.newIncidents,anchors.size,'Unused incident anchors');assert.equal(s.newReviews,reviews.size,'Unused review anchors');assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads.get(pins.floor_position),pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const r of external_observations){const pos=r?.payload?.position;assert.ok(Number.isSafeInteger(pos)&&pos>=1&&pos<=records.length,'Future observation');
 verifyRecord(states[pos-1],r,external_challenges[pos-1],anchors,reviews);assert.deepEqual(r,records[pos-1],'Conflicting signed unified observation');}
 if(complete)assert.equal(s.eventPosition,s.contexts.length,'Uncheckpointed successor events');return s;
}
function proposal({input,change,challenge}){const {payload,policy}=prepare(replay(input,false),change,challenge);return {payload,required_roles:Object.freeze(Object.keys(policy))};}
function verifyHistory(input){
 const s=replay(input,true);
 return Object.freeze({schema:'palaco.citadel.verified-reviewer-succession/1',head_sha256:s.head,position:s.position,event_position:s.eventPosition,event_head_sha256:s.eventHead,
 roster_revisions:Object.freeze(Object.fromEntries(ROLES.map(k=>[k,s.rosters[k].revision]))),
 revoked_ids:Object.freeze(Object.fromEntries(ROLES.map(k=>[k,Object.freeze(s.rosters[k].members.filter(m=>m.revoked).map(m=>m.id))]))),
 emergency_restricted_roles:Object.freeze(ROLES.filter(k=>s.emergencyRoles.has(k))),reviewer_revision:s.reviewers.revision,reviewer_rotations:s.reviewerRotations,revoked_reviewer_ids:Object.freeze(s.reviewers.members.filter(m=>m.revoked).map(m=>m.id)),requalifications:s.requalifications,used_review_ids:Object.freeze([...s.reviewIds]),rotations:s.rotations,emergency_transitions:s.emergencies,successor_checkpoints:s.checkpoints,signatures_verified:s.signatures,spent_incident_ids:Object.freeze([...s.spent]),
 remote_storage_verified:false,physical_custody_verified:false,external_anchor_persistence_verified:false,review_truth_verified:false,incident_truth_verified:false,challenge_freshness_verified:false,independent_organizations_verified:false,
 authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
// Detached historical state; never accepted as a substitute for complete replay.
function verifiedSnapshot(input){
 const s=replay(input,true);
 return structuredClone({head_sha256:s.head,position:s.position,event_head_sha256:s.eventHead,event_position:s.eventPosition,
  reviewers:s.reviewers,rosters:s.rosters,roles:s.roles,restricted_roles:ROLES.filter(k=>s.emergencyRoles.has(k)),
  used_challenges:[...s.used],spent_incident_ids:[...s.spent],used_review_ids:[...s.reviewIds]});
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







const name=i=>'reviewer-succession-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('reviewer-succession-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Record count budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected unified file');const b=readExact(path.join(dir,n),MAX_BYTES);
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact unified encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid unified lock');
 const report=verifyHistory({...trust,records:readRecords(dir)});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid unified lock');return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.193 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');assert.deepEqual(trust.base,previous_trust.base,'Base custody trust changed');
  assert.equal(trust.pins.reviewer_roster_sha256,previous_trust.pins.reviewer_roster_sha256,'Reviewer anchor changed');
  assert.deepEqual(trust.external_reviews.slice(0,previous_trust.external_reviews.length),previous_trust.external_reviews,'Review trust prefix changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Unified floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Unified floor changed');
  assert.deepEqual(trust.external_challenges.slice(0,old.length),previous_trust.external_challenges,'Challenge prefix changed');
  assert.deepEqual(trust.external_incidents.slice(0,previous_trust.external_incidents.length),previous_trust.external_incidents,'Incident trust prefix changed');
  const a=previous_trust.history,b=trust.history;
  assert.ok(b.events.length>=a.events.length,'Event prefix truncated');assert.deepEqual(b.events.slice(0,a.events.length),a.events,'Event prefix changed');
  assert.deepEqual(b.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
  assert.ok(b.pins.floor_position>=a.pins.floor_position,'Event floor regression');if(b.pins.floor_position===a.pins.floor_position)assert.equal(b.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
  const all=[...old,record],report=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record));assert.ok(raw.length<=MAX_BYTES);
  const temp=path.join(dir,'.reviewer-succession-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);assert.deepEqual(readRecords(dir),all,'Published records differ');success=true;
  return Object.freeze({...report,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_RECORDS,ROLES,genesisFor,proposal,messageFor,anchorPayload,recordDigest,verifyHistory,verifiedSnapshot,append,recover};
