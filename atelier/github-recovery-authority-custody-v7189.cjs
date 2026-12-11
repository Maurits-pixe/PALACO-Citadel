'use strict';
// Prospective recovery authority succession, independently signed custody, local POSIX storage.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const R=require('./github-emergency-publisher-v7188.cjs'),L=require('./github-authority-event-ledger-v7184.cjs'),C=require('./github-offline-checkpoint-v7179.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-RECOVERY-AUTHORITY-CUSTODY-V7189\0',MAX_RECORDS=32,MAX_BYTES=1024*1024,LOCK='recovery-custody-v7189.lock';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain custody record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected custody fields');}
const active=r=>r.members.filter(m=>!m.revoked),full=w=>({revision:1,members:w.map(m=>({...m,revoked:false}))});
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Custody or signer overlaps historical role');}
function genesisFor(base,custodians){
 const r=R.verifyHistory(base);return hash('genesis',{base_head_sha256:r.head_sha256,base_event_head_sha256:r.event_head_sha256,base_event_position:r.event_position,custodian_roster_sha256:C.rosterDigest(custodians)});
}
function start(base,history,custodians){
 const b=R.verifyHistory(base),a=base.history,trace=L.checkpointTrace(history);
 for(const k of ['migration_input','genesis'])assert.deepEqual(history[k],a[k],'Event trust changed');
 assert.equal(history.pins.genesis_sha256,a.pins.genesis_sha256,'Event genesis changed');
 assert.ok(history.pins.floor_position>=a.pins.floor_position,'Event floor regression');
 if(history.pins.floor_position===a.pins.floor_position)assert.equal(history.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
 assert.ok(history.events.length>=a.events.length,'Event prefix truncated');
 assert.deepEqual(history.events.slice(0,a.events.length),a.events,'Event prefix changed');
 assert.deepEqual(history.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
 let witness=full(base.base.base.base.roster),publisher=full(base.base.base.publishers),recovery=full(base.recovery);
 for(const r of base.base.base.records)if(r.change.kind==='ROTATION')witness=r.change.roster;
 for(const r of [...base.base.records,...base.records]){
  if(['PUBLISHER_ROTATION','EMERGENCY_PUBLISHER'].includes(r.change.kind))publisher=r.change.roster;
  if(r.change.kind==='WITNESS_ROTATION')witness=r.change.roster;
 }
 for(const r of [witness,publisher,recovery])rosterDigest(r);
 C.rosterDigest(custodians);
 separate(witness.members,trace.roles);separate(publisher.members,[...witness.members,...trace.roles]);
 separate(recovery.members,[...witness.members,...publisher.members,...trace.roles]);
 separate(custodians,[...witness.members,...publisher.members,...recovery.members,...trace.roles]);
 let n=0;const contexts=trace.reports.map((report,i)=>{if(history.events[i].change.kind==='EMERGENCY')n++;
  return {report,trust_sha256:hash('trust-prefix',history.external_emergency_trust.slice(0,n))};});
 return {head:hash('genesis',{base_head_sha256:b.head_sha256,base_event_head_sha256:b.event_head_sha256,base_event_position:b.event_position,custodian_roster_sha256:C.rosterDigest(custodians)}),
  baseHead:b.head_sha256,eventGenesis:history.pins.genesis_sha256,eventHead:b.event_head_sha256,eventPosition:b.event_position,position:0,
  witness,publisher,recovery,custodians,roles:trace.roles,contexts,used:new Set([...base.base.base.external_challenges,...base.base.external_challenges,...base.external_challenges]),
  spent:new Set(b.spent_incident_ids),newIncidents:0,rotations:0,emergencies:0,checkpoints:0};
}
function prepare(s,change,challenge){
 assert.ok(s.position<MAX_RECORDS,'Record budget');assert.ok(hex(challenge)&&!s.used.has(challenge),'Invalid or replayed custody challenge');
 assert.ok(change&&['RECOVERY_ROTATION','EMERGENCY_PUBLISHER','CHECKPOINT'].includes(change.kind),'Invalid custody change');
 let next={...s},transition;
 if(change.kind==='CHECKPOINT'){
  exact(change,['kind']);const c=s.contexts[s.eventPosition];assert.ok(c,'No next event to checkpoint');
  next.eventPosition++;next.eventHead=c.report.head_sha256;next.checkpoints++;
  transition={event_position:next.eventPosition,event_head_sha256:next.eventHead,verified_report_sha256:hash('report',c.report),emergency_trust_sha256:c.trust_sha256};
 }else{
  const emergency=change.kind==='EMERGENCY_PUBLISHER',old=emergency?s.publisher:s.recovery;
  exact(change,emergency?['kind','roster','incident']:['kind','roster']);
  transitionPayload(old,change.roster);const ids=new Set(old.members.map(m=>m.id));
  assert.ok(change.roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New signer already revoked');
  separate(change.roster.members,[...s.witness.members,...(emergency?s.recovery:s.publisher).members,...s.custodians,...s.roles]);
  transition={roster:change.roster};
  if(emergency){
   const incident=change.incident;exact(incident,['id','evidence_sha256','reason','affected_ids']);
   assert.ok(id(incident.id)&&hex(incident.evidence_sha256),'Invalid incident anchor');
   assert.ok(['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid incident reason');
   assert.ok(!s.spent.has(incident.id),'Incident replay');
   const affected=old.members.filter(m=>!m.revoked&&change.roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
   assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires new revocation');assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
   transition={...transition,incident};next.publisher=change.roster;next.spent=new Set([...s.spent,incident.id]);next.newIncidents++;next.emergencies++;
  }else{next.recovery=change.roster;next.rotations++;}
 }
 return {next,payload:{schema:'palaco.citadel.recovery-authority-custody-event/1',kind:change.kind,position:s.position+1,previous_sha256:s.head,
 base_head_sha256:s.baseHead,event_genesis_sha256:s.eventGenesis,previous_event_position:s.eventPosition,previous_event_head_sha256:s.eventHead,
 witness_roster_sha256:rosterDigest(s.witness),publisher_roster_sha256:rosterDigest(s.publisher),recovery_revision:s.recovery.revision,recovery_roster_sha256:rosterDigest(s.recovery),
 custodian_roster_sha256:C.rosterDigest(s.custodians),challenge,transition,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false}};
}
function messageFor(role,p){
 assert.ok(['recovery-outgoing','recovery-incoming','witness-consent','publisher-consent','emergency-recovery','emergency-incoming','emergency-witness','checkpoint','publisher','custody'].includes(role),'Invalid role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Custody signature rejected');}
}
function custodyPayload({payload,signatures}){
 return {schema:'palaco.citadel.independent-recovery-custody/1',position:payload.position,previous_sha256:payload.previous_sha256,base_head_sha256:payload.base_head_sha256,
 event_sha256:hash('signed-event',{payload,signatures}),custodian_roster_sha256:payload.custodian_roster_sha256,challenge:payload.challenge,
 scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function recordDigest(r){return hash('record',r);}
function verifyRecord(s,r,challenge,anchors){
 exact(r,['change','payload','signatures','custody']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Record byte budget');
 const {next,payload:p}=prepare(s,r.change,challenge);assert.deepEqual(r.payload,p,'Custody event payload mismatch');
 const k=r.signatures;
 if(r.change.kind==='RECOVERY_ROTATION'){
  exact(k,['outgoing','incoming','witness','publisher']);pair(active(s.recovery),'recovery-outgoing',p,k.outgoing);pair(active(next.recovery),'recovery-incoming',p,k.incoming);
  pair(active(s.witness),'witness-consent',p,k.witness);pair(active(s.publisher),'publisher-consent',p,k.publisher);
 }else if(r.change.kind==='EMERGENCY_PUBLISHER'){
  const incident=r.change.incident;assert.equal(anchors.get(incident.id),incident.evidence_sha256,'Independent incident anchor mismatch');
  exact(k,['recovery','incoming','witness']);pair(active(s.recovery),'emergency-recovery',p,k.recovery);pair(active(next.publisher),'emergency-incoming',p,k.incoming);
  pair(active(s.witness),'emergency-witness',p,k.witness);
 }else{
  exact(k,['checkpoint','publisher']);pair(active(s.witness),'checkpoint',p,k.checkpoint);pair(active(s.publisher),'publisher',p,k.publisher);
 }
 exact(r.custody,['payload','signatures']);const cp=custodyPayload({payload:p,signatures:k});assert.deepEqual(r.custody.payload,cp,'Custody receipt payload mismatch');pair(s.custodians,'custody',cp,r.custody.signatures);
 next.used=new Set([...s.used,challenge]);next.head=recordDigest(r);next.position=s.position+1;return next;
}
function replay({base,history,custodians,records,pins,external_challenges,external_incidents,external_observations},complete){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256','custodian_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256','custodian_roster_sha256'].every(k=>hex(pins[k])),'Independent custody anchors required');
 assert.equal(C.rosterDigest(custodians),pins.custodian_roster_sha256,'Custodian roster anchor mismatch');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Record count budget');
 assert.ok(Array.isArray(external_challenges)&&external_challenges.length===records.length&&external_challenges.every(hex),'External challenge count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 assert.ok(Array.isArray(external_incidents)&&external_incidents.length<=MAX_RECORDS,'Incident anchor budget');
 const anchors=new Map();for(const a of external_incidents){exact(a,['id','evidence_sha256']);assert.ok(id(a.id)&&hex(a.evidence_sha256)&&!anchors.has(a.id),'Invalid or duplicate incident anchor');anchors.set(a.id,a.evidence_sha256);}
 let s=start(base,history,custodians);assert.equal(s.head,pins.genesis_sha256,'Genesis mismatch');const heads=new Map([[0,s.head]]),states=[];
 for(let i=0;i<records.length;i++){states.push(s);s=verifyRecord(s,records[i],external_challenges[i],anchors);heads.set(i+1,s.head);}
 assert.equal(s.newIncidents,anchors.size,'Unused incident anchors');
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads.get(pins.floor_position),pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const r of external_observations){const pos=r?.payload?.position;assert.ok(Number.isSafeInteger(pos)&&pos>=1&&pos<=records.length,'Future observation');
  verifyRecord(states[pos-1],r,external_challenges[pos-1],anchors);assert.deepEqual(r,records[pos-1],'Conflicting signed custody observation');}
 if(complete)assert.equal(s.eventPosition,s.contexts.length,'Uncheckpointed successor events');return s;
}
function proposal({input,change,challenge}){return prepare(replay(input,false),change,challenge).payload;}
function verifyHistory(input){
 const s=replay(input,true);
 return Object.freeze({schema:'palaco.citadel.verified-recovery-authority-custody/1',head_sha256:s.head,position:s.position,event_position:s.eventPosition,event_head_sha256:s.eventHead,
 recovery_revision:s.recovery.revision,publisher_revision:s.publisher.revision,recovery_rotations:s.rotations,emergency_transitions:s.emergencies,successor_checkpoints:s.checkpoints,
 revoked_recovery_ids:Object.freeze(s.recovery.members.filter(m=>m.revoked).map(m=>m.id)),revoked_publisher_ids:Object.freeze(s.publisher.members.filter(m=>m.revoked).map(m=>m.id)),
 spent_incident_ids:Object.freeze([...s.spent]),event_signatures_verified:8*s.rotations+6*s.emergencies+4*s.checkpoints,custody_signatures_verified:2*s.position,
 physical_custody_verified:false,incident_truth_verified:false,remote_storage_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,challenge_freshness_verified:false,
 authorization:'DENY',release_approved:false,lock_clearance_approved:false});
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






const name=i=>'recovery-custody-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('recovery-custody-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Record count budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected custody file');const b=readExact(path.join(dir,n),MAX_BYTES);
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact custody encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid custody lock');
 const report=verifyHistory({...trust,records:readRecords(dir)});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid custody lock');return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.189 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  for(const k of ['genesis_sha256','custodian_roster_sha256'])assert.equal(trust.pins[k],previous_trust.pins[k],'Custody anchor changed');
  assert.deepEqual(trust.base,previous_trust.base,'Base custody trust changed');assert.deepEqual(trust.custodians,previous_trust.custodians,'Custodian roster changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Custody floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Custody floor changed');
  assert.deepEqual(trust.external_challenges.slice(0,old.length),previous_trust.external_challenges,'Challenge prefix changed');
  assert.deepEqual(trust.external_incidents.slice(0,previous_trust.external_incidents.length),previous_trust.external_incidents,'Incident trust prefix changed');
  const a=previous_trust.history,b=trust.history;
  assert.ok(b.events.length>=a.events.length,'Event prefix truncated');assert.deepEqual(b.events.slice(0,a.events.length),a.events,'Event prefix changed');
  assert.deepEqual(b.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
  assert.ok(b.pins.floor_position>=a.pins.floor_position,'Event floor regression');
  if(b.pins.floor_position===a.pins.floor_position)assert.equal(b.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
  const all=[...old,record],report=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record));assert.ok(raw.length<=MAX_BYTES);
  const temp=path.join(dir,'.recovery-custody-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readRecords(dir),all,'Published records differ');success=true;return Object.freeze({...report,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_RECORDS,genesisFor,proposal,messageFor,custodyPayload,recordDigest,verifyHistory,append,recover};
