'use strict';
// Bounded read-only verification of archive groups and checkpoint witness succession.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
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
function verifyHistory({groups,external_group_trust,pins,external_observations}){
 exact(pins,['storage_id','genesis_sha256','head_sha256','floor_group','floor_sha256','initial_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256','initial_roster_sha256'].every(k=>hex(pins[k])),'Independent group anchors required');
 assert.ok(Array.isArray(groups)&&groups.length>=1&&groups.length<=MAX_GROUPS&&Array.isArray(external_group_trust)&&external_group_trust.length===groups.length,'Group count mismatch');
 assert.ok(Number.isSafeInteger(pins.floor_group)&&pins.floor_group>=1&&pins.floor_group<=groups.length,'Invalid group floor');
 let head=genesisFor(pins.storage_id,groups[0].roster),prior=null,previousRoster=null,total=0,count=0;
 assert.equal(head,pins.genesis_sha256,'Group genesis mismatch');assert.equal(rosterDigest(groups[0].roster),pins.initial_roster_sha256,'Initial roster pin mismatch');
 const positions=new Map(),challenges=new Set(),otherRoles=[];
 for(let i=0;i<groups.length;i++){
  const g=groups[i],t=external_group_trust[i];exact(g,['entries','roster','payload','outgoing_signatures','incoming_signatures']);
  total+=Buffer.byteLength(JSON.stringify(g));assert.ok(total<=MAX_TOTAL,'Group history byte budget');
  assert.deepEqual(t.external_roster,active(g.roster),'Group active roster mismatch');
  const r=C.verifyHistory({...t,entries:g.entries});assert.equal(r.storage_id,pins.storage_id,'Group storage identity mismatch');
  const p=payloadFor({position:i+1,previous_sha256:head,previous_roster:previousRoster,roster:g.roster,report:r,entries:g.entries});
  assert.deepEqual(g.payload,p,'Group handoff payload mismatch');
  if(previousRoster)verifyPair(previousRoster,'outgoing',p,g.outgoing_signatures);else assert.deepEqual(g.outgoing_signatures,[],'Unexpected genesis outgoing signatures');
  verifyPair(g.roster,'incoming',p,g.incoming_signatures);
  for(let j=0;j<g.entries.length;j++){
   const d=details(g.entries[j],t.external_bundle_trust[j]);
   assert.ok(!challenges.has(d.t.external_challenge),'Cross-group replica challenge replay');challenges.add(d.t.external_challenge);
   if(prior&&j===0)boundary(prior,d);
   prior=d;otherRoles.push(...d.roles);
  }
  count+=g.entries.length;head=entryDigest(g);positions.set(i+1,head);previousRoster=g.roster;
 }
 // Final roster includes all retired checkpoint identities and keys.
 for(const w of previousRoster.members)for(const m of otherRoles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Historical checkpoint role overlap across groups');
 assert.equal(head,pins.head_sha256,'Group head mismatch');assert.equal(positions.get(pins.floor_group),pins.floor_sha256,'Group floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['group','head_sha256']);assert.ok(Number.isSafeInteger(o.group)&&o.group>=1&&hex(o.head_sha256));assert.equal(positions.get(o.group),o.head_sha256,'Conflicting or future group observation');}
 return Object.freeze({schema:'palaco.citadel.verified-archive-group-history/1',storage_id:pins.storage_id,group_count:groups.length,segment_count:count,
  head_sha256:head,ledger_sequence:prior.p.ledger_sequence,roster_revision:previousRoster.revision,
  revoked_checkpoint_identities:Object.freeze(previousRoster.members.filter(m=>m.revoked).map(m=>m.id)),
  handoff_signatures_verified:2+4*(groups.length-1),physical_custody_verified:false,external_anchor_persistence_verified:false,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
module.exports={MAX_GROUPS,MAX_TOTAL,genesisFor,payloadFor,messageFor,entryDigest,verifyHistory};
