'use strict';
// Prospective publication succession; private cooperating POSIX storage only.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const D=require('./github-durable-publisher-v7187.cjs'),L=require('./github-authority-event-ledger-v7184.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-EMERGENCY-PUBLISHER-V7188\0',MAX_RECORDS=32,MAX_BYTES=1024*1024,LOCK='emergency-publisher-v7188.lock';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain publisher record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected publisher fields');}
const active=r=>r.members.filter(m=>!m.revoked);
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Publisher or witness overlaps historical role');}
function genesisFor(base,recovery){
 const r=D.verifyHistory(base);return hash('genesis',{base_head_sha256:r.head_sha256,base_event_head_sha256:r.event_head_sha256,base_event_position:r.event_position,recovery_roster_sha256:governanceDigest(recovery)});
}
function start(base,history,recovery){
 const b=D.verifyHistory(base),a=base.history,trace=L.checkpointTrace(history);
 for(const k of ['migration_input','genesis'])assert.deepEqual(history[k],a[k],'Event trust changed');
 assert.equal(history.pins.genesis_sha256,a.pins.genesis_sha256,'Event genesis changed');
 assert.ok(history.pins.floor_position>=a.pins.floor_position,'Event floor regression');
 if(history.pins.floor_position===a.pins.floor_position)assert.equal(history.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
 assert.ok(history.events.length>=a.events.length,'Event prefix truncated');
 assert.deepEqual(history.events.slice(0,a.events.length),a.events,'Event prefix changed');
 assert.deepEqual(history.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
 let witness={revision:1,members:base.base.base.roster.map(w=>({...w,revoked:false}))};
 for(const r of base.base.records)if(r.change.kind==='ROTATION')witness=r.change.roster;
 let publisher={revision:1,members:base.base.publishers.map(w=>({...w,revoked:false}))};
 for(const r of base.records){if(r.change.kind==='PUBLISHER_ROTATION')publisher=r.change.roster;if(r.change.kind==='WITNESS_ROTATION')witness=r.change.roster;}
 governanceDigest(recovery);separate(recovery,[...publisher.members,...witness.members,...trace.roles]);
 rosterDigest(witness);rosterDigest(publisher);separate(witness.members,trace.roles);separate(publisher.members,[...witness.members,...trace.roles]);
 let n=0;const contexts=trace.reports.map((report,i)=>{if(history.events[i].change.kind==='EMERGENCY')n++;
 return {report,trust_sha256:hash('trust-prefix',history.external_emergency_trust.slice(0,n))};});
 return {head:hash('genesis',{base_head_sha256:b.head_sha256,base_event_head_sha256:b.event_head_sha256,base_event_position:b.event_position,recovery_roster_sha256:governanceDigest(recovery)}),
 baseHead:b.head_sha256,eventGenesis:history.pins.genesis_sha256,eventHead:b.event_head_sha256,eventPosition:b.event_position,position:0,
 witness,publisher,recovery,roles:trace.roles,contexts,used:new Set([...base.base.external_challenges,...base.external_challenges]),spent:new Set(),publisherRotations:0,witnessRotations:0,emergencies:0,checkpoints:0};
}
function prepare(s,change,challenge){
 assert.ok(s.position<MAX_RECORDS,'Record budget');assert.ok(hex(challenge)&&!s.used.has(challenge),'Invalid or replayed publication challenge');
 assert.ok(change&&['PUBLISHER_ROTATION','WITNESS_ROTATION','CHECKPOINT','EMERGENCY_PUBLISHER'].includes(change.kind),'Invalid record kind');
 let next={...s},transition;
 if(change.kind==='CHECKPOINT'){
  exact(change,['kind']);const c=s.contexts[s.eventPosition];assert.ok(c,'No next event to checkpoint');
  next.eventPosition++;next.eventHead=c.report.head_sha256;next.checkpoints++;
  transition={event_position:next.eventPosition,event_head_sha256:next.eventHead,verified_report_sha256:hash('report',c.report),emergency_trust_sha256:c.trust_sha256};
 }else{
  const emergency=change.kind==='EMERGENCY_PUBLISHER';
  exact(change,emergency?['kind','roster','incident']:['kind','roster']);const pub=emergency||change.kind==='PUBLISHER_ROTATION',old=pub?s.publisher:s.witness;
  transitionPayload(old,change.roster);const ids=new Set(old.members.map(m=>m.id));
  assert.ok(change.roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New signer already revoked');
  separate(change.roster.members,[...(pub?s.witness:s.publisher).members,...s.roles,...s.recovery]);
  if(pub){next.publisher=change.roster;next.publisherRotations++;}else{next.witness=change.roster;next.witnessRotations++;}
  transition={roster:change.roster};
  if(emergency){
   const incident=change.incident;exact(incident,['id','evidence_sha256','reason','affected_ids']);
   assert.ok(typeof incident.id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(incident.id)&&hex(incident.evidence_sha256),'Invalid incident anchor');
   assert.ok(['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid incident reason');
   assert.ok(!s.spent.has(incident.id),'Incident replay');
   const affected=old.members.filter(m=>!m.revoked&&change.roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
   assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires new revocation');assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
   transition={...transition,incident};next.spent=new Set([...s.spent,incident.id]);next.emergencies++;
  }
 }
 return {next,payload:{schema:'palaco.citadel.emergency-publisher-record/1',kind:change.kind,position:s.position+1,previous_sha256:s.head,
 base_head_sha256:s.baseHead,event_genesis_sha256:s.eventGenesis,previous_event_position:s.eventPosition,previous_event_head_sha256:s.eventHead,
 witness_revision:s.witness.revision,witness_roster_sha256:rosterDigest(s.witness),publisher_revision:s.publisher.revision,publisher_roster_sha256:rosterDigest(s.publisher),
 recovery_roster_sha256:governanceDigest(s.recovery),challenge,transition,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false}};
}
function messageFor(role,p){
 assert.ok(['recovery','emergency-incoming','emergency-witness','publisher-outgoing','publisher-incoming','witness-consent','witness-outgoing','witness-incoming','checkpoint','publisher'].includes(role),'Invalid role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(roster,role,p,sigs){
 const members=active(roster);assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Publisher succession signature rejected');}
}
function recordDigest(r){return hash('record',r);}
function verifyRecord(s,r,challenge){
 exact(r,['change','payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Record byte budget');
 const {next,payload:p}=prepare(s,r.change,challenge);assert.deepEqual(r.payload,p,'Publisher record payload mismatch');
 const k=r.signatures;
 if(r.change.kind==='EMERGENCY_PUBLISHER'){
  exact(k,['recovery','incoming','witness']);
  pair({members:s.recovery.map(w=>({...w,revoked:false}))},'recovery',p,k.recovery);
  pair(next.publisher,'emergency-incoming',p,k.incoming);pair(s.witness,'emergency-witness',p,k.witness);
 }else if(r.change.kind==='PUBLISHER_ROTATION'){
  exact(k,['outgoing','incoming','witness']);pair(s.publisher,'publisher-outgoing',p,k.outgoing);pair(next.publisher,'publisher-incoming',p,k.incoming);pair(s.witness,'witness-consent',p,k.witness);
 }else if(r.change.kind==='WITNESS_ROTATION'){
  exact(k,['outgoing','incoming','publisher']);pair(s.witness,'witness-outgoing',p,k.outgoing);pair(next.witness,'witness-incoming',p,k.incoming);pair(s.publisher,'publisher',p,k.publisher);
 }else{
  exact(k,['checkpoint','publisher']);pair(s.witness,'checkpoint',p,k.checkpoint);pair(s.publisher,'publisher',p,k.publisher);
 }
 next.used=new Set([...s.used,challenge]);next.head=recordDigest(r);next.position=s.position+1;return next;
}
function replay({base,history,recovery,records,pins,external_challenges,external_incidents,external_observations},complete){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256','recovery_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(pins[k])),'Independent anchors required');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Record count budget');
 assert.ok(Array.isArray(external_challenges)&&external_challenges.length===records.length&&external_challenges.every(hex),'External challenge count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid floor');
 assert.equal(governanceDigest(recovery),pins.recovery_roster_sha256,'Recovery roster anchor mismatch');
 assert.ok(Array.isArray(external_incidents)&&external_incidents.length<=MAX_RECORDS,'Incident anchor budget');
 const anchors=new Map();for(const a of external_incidents){exact(a,['id','evidence_sha256']);assert.ok(typeof a.id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(a.id)&&hex(a.evidence_sha256)&&!anchors.has(a.id),'Invalid or duplicate incident anchor');anchors.set(a.id,a.evidence_sha256);}
 let s=start(base,history,recovery);assert.equal(s.head,pins.genesis_sha256,'Genesis mismatch');const heads=new Map([[0,s.head]]),states=[];
 for(let i=0;i<records.length;i++){states.push(s);const r=records[i];if(r.change.kind==='EMERGENCY_PUBLISHER')assert.equal(anchors.get(r.change.incident.id),r.change.incident.evidence_sha256,'Independent incident anchor mismatch');s=verifyRecord(s,r,external_challenges[i]);heads.set(i+1,s.head);}
 assert.equal(s.spent.size,anchors.size,'Unused incident anchors');
 assert.equal(s.head,pins.head_sha256,'Head mismatch');assert.equal(heads.get(pins.floor_position),pins.floor_sha256,'Floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const r of external_observations){
  const pos=r?.payload?.position;assert.ok(Number.isSafeInteger(pos)&&pos>=1&&pos<=records.length,'Future observation');
  if(r.change.kind==='EMERGENCY_PUBLISHER')assert.equal(anchors.get(r.change.incident.id),r.change.incident.evidence_sha256,'Independent incident anchor mismatch');
  verifyRecord(states[pos-1],r,external_challenges[pos-1]);assert.deepEqual(r,records[pos-1],'Conflicting signed publication observation');
 }
 if(complete)assert.equal(s.eventPosition,s.contexts.length,'Uncheckpointed successor events');
 return s;
}
function proposal({input,change,challenge}){return prepare(replay(input,false),change,challenge).payload;}
function verifyHistory(input){
 const s=replay(input,true);
 return Object.freeze({schema:'palaco.citadel.verified-emergency-publisher-history/1',head_sha256:s.head,position:s.position,event_position:s.eventPosition,event_head_sha256:s.eventHead,
 publisher_revision:s.publisher.revision,witness_revision:s.witness.revision,publisher_rotations:s.publisherRotations,witness_rotations:s.witnessRotations,successor_checkpoints:s.checkpoints,
 revoked_publisher_ids:Object.freeze(s.publisher.members.filter(m=>m.revoked).map(m=>m.id)),revoked_witness_ids:Object.freeze(s.witness.members.filter(m=>m.revoked).map(m=>m.id)),
 emergency_transitions:s.emergencies,spent_incident_ids:Object.freeze([...s.spent]),incident_truth_verified:false,signatures_verified:6*(s.publisherRotations+s.witnessRotations)+4*s.checkpoints,remote_publication_verified:false,external_anchor_persistence_verified:false,
 independent_organizations_verified:false,challenge_freshness_verified:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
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





const name=i=>'emergency-publisher-'+String(i).padStart(4,'0')+'.json';
function readRecords(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('emergency-publisher-')&&n!==LOCK).sort();assert.ok(names.length<=MAX_RECORDS,'Record count budget');
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected publisher file');const b=readExact(path.join(dir,n),MAX_BYTES);
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),r=JSON.parse(text);assert.equal(JSON.stringify(r),text,'Non-exact publisher encoding');return r;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid publisher lock');
 const report=verifyHistory({...trust,records:readRecords(dir)});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid publisher lock');return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.188 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readRecords(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,records:old});
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');assert.deepEqual(trust.base,previous_trust.base,'Base publication trust changed');
  assert.deepEqual(trust.recovery,previous_trust.recovery,'Recovery roster changed');assert.equal(trust.pins.recovery_roster_sha256,previous_trust.pins.recovery_roster_sha256,'Recovery anchor changed');
  assert.deepEqual(trust.external_incidents.slice(0,previous_trust.external_incidents.length),previous_trust.external_incidents,'Incident trust prefix changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Publication floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Publication floor changed');
  assert.deepEqual(trust.external_challenges.slice(0,old.length),previous_trust.external_challenges,'Challenge prefix changed');
  const a=previous_trust.history,b=trust.history;
  assert.ok(b.events.length>=a.events.length,'Event prefix truncated');assert.deepEqual(b.events.slice(0,a.events.length),a.events,'Event prefix changed');
  assert.deepEqual(b.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
  assert.ok(b.pins.floor_position>=a.pins.floor_position,'Event floor regression');
  if(b.pins.floor_position===a.pins.floor_position)assert.equal(b.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
  const all=[...old,record],report=verifyHistory({...trust,records:all});
  const raw=Buffer.from(JSON.stringify(record));assert.ok(raw.length<=MAX_BYTES);
  const temp=path.join(dir,'.emergency-publisher-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_BYTES),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readRecords(dir),all,'Published records differ');success=true;return Object.freeze({...report,record_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_RECORDS,genesisFor,proposal,messageFor,recordDigest,verifyHistory,append,recover};
