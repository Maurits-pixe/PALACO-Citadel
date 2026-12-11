'use strict';
// Separate prospective event ledger; read-only verification and private POSIX publication.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const C=require('./github-offline-checkpoint-v7179.cjs'),E=require('./github-durable-archive-group-v7181.cjs'),H=require('./github-genesis-handoff-v7182.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-AUTHORITY-EVENT-LEDGER-V7184\0',MAX_EVENTS=16,MAX_TOTAL=256*1024*1024,LOCK='authority-event-v7184.lock';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain event record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected event fields');}
const active=r=>r.members.filter(m=>!m.revoked);
const fixed=r=>active(r).map(({id,spki_sha256,public_key_pem})=>({id,spki_sha256,public_key_pem}));
function details(entry,t){
 const v=JSON.parse(Buffer.from(entry.bundle_base64,'base64').toString('utf8')),p=entry.payload;
 const roles=[...v.roster];
 for(let i=0;i<v.evidence.archives.length;i++){
  const a=v.evidence.archives[i],c=t.external_archive_trust[i].context;
  roles.push(...a.witnesses,...c.checkpoints,...c.base.genesis.members,...c.base.governance);
  for(const e of c.base.entries)roles.push(...e.transition.payload.roster.members);
  const snapshot=JSON.parse(Buffer.from(a.snapshot_base64,'base64').toString('utf8'));
  for(const e of snapshot.entries)roles.push(...e.event.payload.transition.roster.members);
 }
 return {v,p,t,roles};
}
function boundary(old,next){
 assert.equal(next.p.ledger_sequence,old.p.ledger_sequence+1,'Exactly one recovery append at group boundary');
 assert.equal(next.t.external_anchors.genesis_sha256,old.t.external_anchors.genesis_sha256,'Ledger genesis changed');
 assert.equal(next.t.external_roster_sha256,old.t.external_roster_sha256,'Replica roster changed');
 assert.ok(next.p.ledger_floor_sequence>=old.p.ledger_floor_sequence,'Ledger floor regression');
 if(next.p.ledger_floor_sequence===old.p.ledger_floor_sequence)assert.equal(next.p.ledger_floor_sha256,old.p.ledger_floor_sha256,'Ledger floor changed');
 const a=Buffer.from(old.v.evidence.ledger_base64,'base64'),b=Buffer.from(next.v.evidence.ledger_base64,'base64');
 assert.ok(b.length>a.length&&b.subarray(0,a.length).equals(a),'Ledger prefix altered across groups');
 assert.deepEqual(next.v.evidence.archives.slice(0,old.p.ledger_sequence),old.v.evidence.archives,'Archive prefix altered across groups');
 assert.deepEqual(next.t.external_archive_trust.slice(0,old.p.ledger_sequence),old.t.external_archive_trust,'Trust prefix altered across groups');
}



function separate(a,c,roles){
 for(const w of a.members)for(const m of [...c.members,...roles])assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Authority overlaps historical role');
 for(const w of c.members)for(const m of roles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Checkpoint overlaps historical role');
}
function start(migration_input,genesis){
 const m=H.verifyMigration(migration_input),migrated=migration_input.migrated;
 const authorityGenesis=H.authorityGenesis(m,genesis);
 assert.deepEqual(genesis.members,migrated.external_authority.map(w=>({...w,revoked:false})),'Initial authority differs from migration');
 const checkpoint=migrated.groups.at(-1).group.roster,roles=[],challenges=new Set();let prior;
 for(let i=0;i<migrated.groups.length;i++){const g=migrated.groups[i].group,t=migrated.external_group_trust[i];
  for(let j=0;j<g.entries.length;j++){prior=details(g.entries[j],t.external_bundle_trust[j]);roles.push(...prior.roles);challenges.add(prior.t.external_challenge);}}
 separate(genesis,checkpoint,roles);
 const head=hash('genesis',{migration_sha256:m.migration_sha256,authority_genesis_sha256:authorityGenesis,archive_head_sha256:m.migrated_head_sha256});
 return {migration:m,authority:genesis,checkpoint,archiveHead:m.migrated_head_sha256,head,position:0,groupCount:migrated.groups.length,
  prior,roles,challenges,spent:new Set(),emergencyCount:0,rotationCount:0,total:Buffer.byteLength(JSON.stringify(migrated.groups))};
}
function genesisFor(migration_input,genesis){return start(migration_input,genesis).head;}
function prepare(s,change,trust){
 assert.ok(s.position<MAX_EVENTS,'Event budget');
 assert.ok(change&&['AUTHORITY','EMERGENCY'].includes(change.kind),'Invalid event kind');
 const common={schema:'palaco.citadel.authority-event/1',kind:change.kind,position:s.position+1,previous_sha256:s.head,
  migration_sha256:s.migration.migration_sha256,archive_head_sha256:s.archiveHead,authority_revision:s.authority.revision,
  authority_roster_sha256:rosterDigest(s.authority),checkpoint_roster_sha256:rosterDigest(s.checkpoint)};
 let next={...s},transition;
 if(change.kind==='AUTHORITY'){
  exact(change,['kind','roster']);assert.equal(trust,undefined,'Unexpected emergency trust');
  transitionPayload(s.authority,change.roster);
  const old=new Set(s.authority.members.map(m=>m.id));assert.ok(change.roster.members.filter(m=>!old.has(m.id)).every(m=>!m.revoked),'New authority already revoked');
  separate(change.roster,s.checkpoint,s.roles);
  transition={roster:change.roster};next.authority=change.roster;next.rotationCount++;
 }else{
  exact(change,['kind','group','incident']);exact(change.group,['entries','roster']);exact(trust,['group_trust','incident_anchor']);
  const g=change.group,t=trust.group_trust,anchor=trust.incident_anchor;
  exact(anchor,['id','evidence_sha256']);assert.ok(id(anchor.id)&&hex(anchor.evidence_sha256),'Invalid incident anchor');
  assert.equal(change.incident.id,anchor.id,'Incident identity mismatch');assert.equal(change.incident.evidence_sha256,anchor.evidence_sha256,'Incident digest mismatch');
  assert.ok(!s.spent.has(anchor.id),'Incident replay');
  assert.ok(s.groupCount<E.MAX_GROUPS,'Group capacity');assert.deepEqual(t.external_roster,fixed(g.roster),'Incoming roster mismatch');
  const r=C.verifyHistory({...t,entries:g.entries});assert.equal(r.storage_id,s.migration.storage_id,'Storage identity mismatch');
  const roles=[...s.roles],challenges=new Set(s.challenges);let prior=s.prior;
  for(let i=0;i<g.entries.length;i++){const d=details(g.entries[i],t.external_bundle_trust[i]);assert.ok(!challenges.has(d.t.external_challenge),'Replica challenge replay');
   challenges.add(d.t.external_challenge);if(i===0)boundary(prior,d);prior=d;roles.push(...d.roles);}
  const handoff=E.payloadFor({position:s.groupCount+1,previous_sha256:s.archiveHead,previous_roster:s.checkpoint,roster:g.roster,report:r,entries:g.entries});
  transition={emergency:E.emergencyPayload({handoff,previous_roster:s.checkpoint,roster:g.roster,incident:change.incident,authority:fixed(s.authority)}),
   group_trust_sha256:hash('group-trust',t)};
  separate(s.authority,g.roster,roles);
  next={...next,checkpoint:g.roster,roles,challenges,prior,spent:new Set([...s.spent,anchor.id]),groupCount:s.groupCount+1,emergencyCount:s.emergencyCount+1};
 }
 return {next,payload:{...common,transition,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false}};
}
function messageFor(role,p){assert.ok(['authority-outgoing','authority-incoming','checkpoint','emergency-authority','emergency-incoming'].includes(role),'Invalid event role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));}
function verifyPair(r,role,p,sigs){
 const members=active(r);assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked event signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Event signature rejected');}
}
function entryDigest(e){return hash('event',e);}
function advance(s,e,t){
 exact(e,['change','payload','signatures']);const {next,payload}=prepare(s,e.change,t);assert.deepEqual(e.payload,payload,'Event payload mismatch');
 if(e.change.kind==='AUTHORITY'){
  exact(e.signatures,['outgoing','incoming','checkpoint']);verifyPair(s.authority,'authority-outgoing',payload,e.signatures.outgoing);
  verifyPair(next.authority,'authority-incoming',payload,e.signatures.incoming);verifyPair(s.checkpoint,'checkpoint',payload,e.signatures.checkpoint);
 }else{
  exact(e.signatures,['authority','incoming']);verifyPair(s.authority,'emergency-authority',payload,e.signatures.authority);verifyPair(next.checkpoint,'emergency-incoming',payload,e.signatures.incoming);
 }
 next.head=entryDigest(e);next.position=s.position+1;
 if(e.change.kind==='EMERGENCY')next.archiveHead=next.head;
 next.total=s.total+Buffer.byteLength(JSON.stringify(e));assert.ok(next.total<=MAX_TOTAL,'Event history byte budget');return next;
}
function replay({migration_input,genesis,events,pins,external_emergency_trust,external_observations},trace){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(pins[k])),'Independent event anchors required');
 assert.ok(Array.isArray(events)&&events.length<=MAX_EVENTS,'Event count budget');
 assert.ok(Array.isArray(external_emergency_trust)&&external_emergency_trust.length<=MAX_EVENTS,'Emergency trust budget');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=events.length,'Invalid event floor');
 let s=start(migration_input,genesis),i=0;assert.equal(s.head,pins.genesis_sha256,'Event genesis mismatch');
 const positions=new Map([[0,s.head]]);
 for(const e of events){s=advance(s,e,e.change.kind==='EMERGENCY'?external_emergency_trust[i++]:undefined);positions.set(s.position,s.head);if(trace)trace.push(reportFor(s));}
 assert.equal(i,external_emergency_trust.length,'Unused emergency trust');
 assert.equal(s.head,pins.head_sha256,'Event head mismatch');assert.equal(positions.get(pins.floor_position),pins.floor_sha256,'Event floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['position','head_sha256']);assert.ok(Number.isSafeInteger(o.position)&&hex(o.head_sha256));assert.equal(positions.get(o.position),o.head_sha256,'Conflicting or future event observation');}
 return s;
}
function proposal({history,change,emergency_trust}){return prepare(replay(history),change,emergency_trust).payload;}
function reportFor(s){
 return Object.freeze({schema:'palaco.citadel.verified-authority-event-ledger/1',head_sha256:s.head,position:s.position,archive_head_sha256:s.archiveHead,
 authority_revision:s.authority.revision,checkpoint_revision:s.checkpoint.revision,ledger_sequence:s.prior.p.ledger_sequence,
 authority_transitions:s.rotationCount,emergency_transitions:s.emergencyCount,spent_incident_ids:Object.freeze([...s.spent]),
 revoked_authority_ids:Object.freeze(s.authority.members.filter(m=>m.revoked).map(m=>m.id)),revoked_checkpoint_ids:Object.freeze(s.checkpoint.members.filter(m=>m.revoked).map(m=>m.id)),
 event_signatures_verified:s.rotationCount*6+s.emergencyCount*4,external_anchor_persistence_verified:false,incident_truth_verified:false,operational_authority_activated:false,
 authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
function verifyHistory(input){return reportFor(replay(input));}
// Internal state never accepted from a caller; publish a trace only after all external pins verify.
function checkpointTrace(input){
 const reports=[],s=replay(input,reports);
 const roles=[...s.authority.members,...s.checkpoint.members,...s.roles].map(m=>({id:m.id,spki_sha256:m.spki_sha256}));
 return {reports,roles,report:reportFor(s)};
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



const name=i=>'authority-event-'+String(i).padStart(4,'0')+'.json';
function readEvents(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('authority-event-')&&n!==LOCK).sort();
 assert.ok(names.length<=MAX_EVENTS,'Event count budget');let total=0;
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected event file');
 const z=stat(path.join(dir,n));assert.ok(z&&z.size<=BigInt(MAX_TOTAL-total),'Event byte budget');
 const b=readExact(path.join(dir,n),MAX_TOTAL-total);total+=b.length;
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),e=JSON.parse(text);assert.equal(JSON.stringify(e),text,'Non-exact event encoding');return e;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid event lock');
 const report=verifyHistory({...trust,events:readEvents(dir)});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid event lock');
 return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,event,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.184 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readEvents(dir);assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,events:old});
  assert.equal(trust.pins.genesis_sha256,previous_trust.pins.genesis_sha256,'Genesis anchor changed');
  assert.deepEqual(trust.migration_input,previous_trust.migration_input,'Migration trust changed');
  assert.deepEqual(trust.genesis,previous_trust.genesis,'Authority genesis changed');
  assert.ok(trust.pins.floor_position>=previous_trust.pins.floor_position,'Event floor regression');
  if(trust.pins.floor_position===previous_trust.pins.floor_position)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Event floor changed');
  assert.deepEqual(trust.external_emergency_trust.slice(0,previous_trust.external_emergency_trust.length),previous_trust.external_emergency_trust,'Emergency trust prefix altered');
  const all=[...old,event],report=verifyHistory({...trust,events:all});
  const raw=Buffer.from(JSON.stringify(event)),temp=path.join(dir,'.authority-event-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_TOTAL),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readEvents(dir),all,'Published history differs');success=true;
  return Object.freeze({...report,event_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_EVENTS,genesisFor,proposal,messageFor,entryDigest,verifyHistory,checkpointTrace,append,recover};
