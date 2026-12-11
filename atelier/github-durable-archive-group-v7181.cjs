'use strict';
// Bounded read-only verification of archive groups and checkpoint witness succession.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const C=require('./github-offline-checkpoint-v7179.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-ARCHIVE-GROUP-ROTATION-V7180\0',MAX_GROUPS=8,MAX_TOTAL=256*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain group record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected fields');}
const active=r=>r.members.filter(m=>!m.revoked).map(({id,spki_sha256,public_key_pem})=>({id,spki_sha256,public_key_pem}));
function genesisFor(storage_id,roster){
 assert.ok(typeof storage_id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(storage_id),'Storage identity required');
 assert.equal(roster.revision,1,'Genesis roster revision');assert.ok(roster.members.every(m=>!m.revoked),'Genesis revocation not allowed');
 return hash('genesis',{storage_id,roster_sha256:rosterDigest(roster)});
}
function payloadFor({position,previous_sha256,previous_roster,roster,report,entries}){
 assert.ok(Number.isSafeInteger(position)&&position>=1&&position<=MAX_GROUPS&&hex(previous_sha256),'Group context');
 if(previous_roster)transitionPayload(previous_roster,roster);else assert.equal(roster.revision,1);
 return {schema:'palaco.citadel.archive-group-handoff/1',position,previous_sha256,storage_id:report.storage_id,
  previous_roster_sha256:previous_roster?rosterDigest(previous_roster):null,roster_sha256:rosterDigest(roster),
  group_head_sha256:report.head_sha256,group_entry_count:entries.length,group_entries_sha256:hash('entries',entries),
  ledger_sequence:report.ledger_sequence,ledger_head_sha256:report.ledger_head_sha256,
  scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(role,p){assert.ok(['outgoing','incoming'].includes(role),'Invalid handoff role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));}
function entryDigest(g){return hash('group',{payload:g.payload,outgoing:g.outgoing_signatures,incoming:g.incoming_signatures});}
function verifyPair(r,role,p,sigs){
 const members=active(r);assert.ok(Array.isArray(sigs)&&sigs.length===2,'Two handoff signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked handoff signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid handoff signature');
  const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Handoff signature rejected');}
}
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

const EMERGENCY_DOMAIN='PALACO-CITADEL-ARCHIVE-GROUP-EMERGENCY-V7181\0';
const LOCK='archive-group-v7181.lock';
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
function emergencyGenesis(storage_id,roster,authority){
 return sha(EMERGENCY_DOMAIN+'genesis\0'+JSON.stringify({original_genesis_sha256:genesisFor(storage_id,roster),authority_sha256:governanceDigest(authority)}));
}
function emergencyPayload({handoff,previous_roster,roster,incident,authority}){
 transitionPayload(previous_roster,roster);
 exact(incident,['id','evidence_sha256','reason','affected_ids']);
 assert.ok(typeof incident.id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(incident.id)&&hex(incident.evidence_sha256),'Invalid incident anchor');
 assert.ok(['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid incident reason');
 const affected=previous_roster.members.filter(m=>!m.revoked&&roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
 assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires new revocation');
 assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
 const old=new Set(previous_roster.members.map(m=>m.id));assert.ok(roster.members.filter(m=>!old.has(m.id)).every(m=>!m.revoked),'Newly admitted witness already revoked');
 return {schema:'palaco.citadel.archive-group-emergency/1',handoff,incident,authority_sha256:governanceDigest(authority),authorization:'DENY',release_approved:false};
}
function emergencyMessage(role,p){assert.ok(['authority','incoming'].includes(role));return Buffer.from(EMERGENCY_DOMAIN+role+'\0'+JSON.stringify(p));}
function verifyEmergencyPair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2,'Two emergency signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Emergency signer identity mismatch');assert.equal(s.spki_sha256,m.spki_sha256,'Emergency key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature));const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,emergencyMessage(role,p),crypto.createPublicKey(m.public_key_pem),b),'Emergency signature rejected');}
}
function recordDigest(g){return g.kind==='REGULAR'?entryDigest(g.group):sha(EMERGENCY_DOMAIN+'record\0'+JSON.stringify(g));}

function verifyHistory({groups,external_group_trust,pins,external_observations,external_authority,external_incidents}){
 exact(pins,['storage_id','genesis_sha256','head_sha256','floor_group','floor_sha256','initial_roster_sha256','authority_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256','initial_roster_sha256'].every(k=>hex(pins[k])),'Independent group anchors required');
 assert.ok(Array.isArray(groups)&&groups.length>=1&&groups.length<=MAX_GROUPS&&Array.isArray(external_group_trust)&&external_group_trust.length===groups.length,'Group count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_group)&&pins.floor_group>=1&&pins.floor_group<=groups.length,'Invalid group floor');
 assert.equal(governanceDigest(external_authority),pins.authority_sha256,'Emergency authority anchor mismatch');
 assert.ok(Array.isArray(external_incidents)&&external_incidents.length<=MAX_GROUPS,'Incident anchor budget');const incidents=new Map(),spent=new Set();
 for(const a of external_incidents){exact(a,['id','evidence_sha256']);assert.ok(typeof a.id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(a.id)&&hex(a.evidence_sha256)&&!incidents.has(a.id),'Duplicate or invalid incident anchor');incidents.set(a.id,a.evidence_sha256);}
 let head=emergencyGenesis(pins.storage_id,groups[0].group.roster,external_authority),prior=null,previousRoster=null,total=0,count=0,emergencyCount=0;
 assert.equal(head,pins.genesis_sha256,'Group genesis mismatch');assert.equal(rosterDigest(groups[0].group.roster),pins.initial_roster_sha256,'Initial roster pin mismatch');
 const positions=new Map(),challenges=new Set(),otherRoles=[];
 for(let i=0;i<groups.length;i++){
  const record=groups[i],g=record.group,t=external_group_trust[i];exact(record,['kind','group','emergency']);exact(g,['entries','roster','payload','outgoing_signatures','incoming_signatures']);
  total+=Buffer.byteLength(JSON.stringify(record));assert.ok(total<=MAX_TOTAL,'Group history byte budget');
  assert.deepEqual(t.external_roster,active(g.roster),'Group active roster mismatch');
  const r=C.verifyHistory({...t,entries:g.entries});assert.equal(r.storage_id,pins.storage_id,'Group storage identity mismatch');
  const p=payloadFor({position:i+1,previous_sha256:head,previous_roster:previousRoster,roster:g.roster,report:r,entries:g.entries});
  assert.deepEqual(g.payload,p,'Group handoff payload mismatch');
  if(record.kind==='REGULAR'){
   assert.equal(record.emergency,null,'Unexpected emergency evidence');
   if(previousRoster)verifyPair(previousRoster,'outgoing',p,g.outgoing_signatures);else assert.deepEqual(g.outgoing_signatures,[],'Unexpected genesis outgoing signatures');
   verifyPair(g.roster,'incoming',p,g.incoming_signatures);
  }else{
   assert.equal(record.kind,'EMERGENCY','Invalid group kind');assert.ok(previousRoster,'Emergency genesis forbidden');
   assert.deepEqual(g.outgoing_signatures,[],'Emergency must not claim outgoing consent');
   assert.deepEqual(g.incoming_signatures,[],'Emergency requires separate signature domain');
   const e=record.emergency;exact(e,['payload','authority_signatures','incoming_signatures']);
   const ep=emergencyPayload({handoff:p,previous_roster:previousRoster,roster:g.roster,incident:e.payload.incident,authority:external_authority});
   assert.deepEqual(e.payload,ep,'Emergency payload mismatch');
   assert.ok(!spent.has(ep.incident.id)&&incidents.get(ep.incident.id)===ep.incident.evidence_sha256,'Incident anchor absent, mismatched or reused');
   verifyEmergencyPair(external_authority,'authority',ep,e.authority_signatures);verifyEmergencyPair(active(g.roster),'incoming',ep,e.incoming_signatures);
   spent.add(ep.incident.id);emergencyCount++;
  }
  for(let j=0;j<g.entries.length;j++){
   const d=details(g.entries[j],t.external_bundle_trust[j]);
   assert.ok(!challenges.has(d.t.external_challenge),'Cross-group replica challenge replay');challenges.add(d.t.external_challenge);
   if(prior&&j===0)boundary(prior,d);
   prior=d;otherRoles.push(...d.roles);
  }
  count+=g.entries.length;head=recordDigest(record);positions.set(i+1,head);previousRoster=g.roster;
 }
 // Final roster includes all retired checkpoint identities and keys.
 for(const w of previousRoster.members)for(const m of otherRoles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Historical checkpoint role overlap across groups');
 assert.equal(spent.size,incidents.size,'Unused incident anchors');
 for(const w of external_authority)for(const m of [...otherRoles,...previousRoster.members])assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Emergency authority overlaps historical role');
 assert.equal(head,pins.head_sha256,'Group head mismatch');assert.equal(positions.get(pins.floor_group),pins.floor_sha256,'Group floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['group','head_sha256']);assert.ok(Number.isSafeInteger(o.group)&&o.group>=1&&hex(o.head_sha256));assert.equal(positions.get(o.group),o.head_sha256,'Conflicting or future group observation');}
 return Object.freeze({schema:'palaco.citadel.verified-emergency-archive-group-history/1',storage_id:pins.storage_id,group_count:groups.length,segment_count:count,
  head_sha256:head,ledger_sequence:prior.p.ledger_sequence,roster_revision:previousRoster.revision,
  revoked_checkpoint_identities:Object.freeze(previousRoster.members.filter(m=>m.revoked).map(m=>m.id)),
  emergency_transitions:emergencyCount,incident_truth_verified:false,handoff_signatures_verified:2+4*(groups.length-1),physical_custody_verified:false,external_anchor_persistence_verified:false,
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


const name=i=>'archive-group-'+String(i).padStart(4,'0')+'.json';
function readGroups(dir){
 const names=fs.readdirSync(dir).filter(n=>n.startsWith('archive-group-')&&n!==LOCK).sort();
 assert.ok(names.length<=MAX_GROUPS,'Group count budget');let total=0;
 return names.map((n,i)=>{assert.equal(n,name(i+1),'Missing or unexpected group file');
 const s=stat(path.join(dir,n));assert.ok(s&&s.size<=BigInt(MAX_TOTAL-total),'Group byte budget');
 const b=readExact(path.join(dir,n),MAX_TOTAL-total);total+=b.length;
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b),v=JSON.parse(text);assert.equal(JSON.stringify(v),text,'Non-exact group encoding');return v;});
}
function recover({directory:dest,trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),before=stat(lock);if(before)assert.ok(before.isFile()&&before.nlink===1n,'Invalid group lock');
 const report=verifyHistory({...trust,groups:readGroups(dir)});
 const after=stat(lock);if(after)assert.ok(after.isFile()&&after.nlink===1n,'Invalid group lock');
 return Object.freeze({...report,writer_lock_present:!!(before||after)});
}
function append({directory:dest,record,trust,previous_trust}){
 const dir=directory(dest),lock=path.join(dir,LOCK),fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,'PALACO v7.181 DRAFT / HOLD / DENY\n');fs.fsyncSync(fd);syncDir(dir);
  const old=readGroups(dir);
  if(old.length){
   assert.ok(previous_trust,'Independent previous anchors required');verifyHistory({...previous_trust,groups:old});
   for(const k of ['storage_id','genesis_sha256','initial_roster_sha256','authority_sha256'])assert.equal(trust.pins[k],previous_trust.pins[k],'Group anchor changed');
   assert.ok(trust.pins.floor_group>=previous_trust.pins.floor_group,'Group floor regression');
   if(trust.pins.floor_group===previous_trust.pins.floor_group)assert.equal(trust.pins.floor_sha256,previous_trust.pins.floor_sha256,'Group floor changed');
   assert.deepEqual(trust.external_group_trust.slice(0,old.length),previous_trust.external_group_trust,'Group trust prefix altered');
   assert.deepEqual(trust.external_authority,previous_trust.external_authority,'Authority changed');
   assert.deepEqual(trust.external_incidents.slice(0,previous_trust.external_incidents.length),previous_trust.external_incidents,'Incident trust prefix altered');
  }else assert.equal(previous_trust,undefined,'Missing predecessor groups');
  const all=[...old,record],report=verifyHistory({...trust,groups:all});
  const raw=Buffer.from(JSON.stringify(record)),temp=path.join(dir,'.archive-group-'+crypto.randomBytes(16).toString('hex')+'.tmp'),target=path.join(dir,name(all.length));
  const out=fs.openSync(temp,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
  assert.deepEqual(readExact(temp,MAX_TOTAL),raw,'Staged bytes differ');
  fs.linkSync(temp,target);syncDir(dir);fs.unlinkSync(temp);syncDir(dir);
  assert.deepEqual(readGroups(dir),all,'Published history differs');success=true;
  return Object.freeze({...report,group_published:true});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={LOCK,MAX_GROUPS,MAX_TOTAL,emergencyGenesis,payloadFor,messageFor,emergencyPayload,emergencyMessage,recordDigest,verifyHistory,append,recover};
