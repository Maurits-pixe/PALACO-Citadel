'use strict';
// A single read-only emergency successor bound to an independently pinned authority head.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const C=require('./github-offline-checkpoint-v7179.cjs'),E=require('./github-durable-archive-group-v7181.cjs'),H=require('./github-genesis-handoff-v7182.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-AUTHORITY-EMERGENCY-BINDING-V7183\0',MAX_TOTAL=256*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain emergency record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected emergency fields');}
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


function prepare({authority_history,external_authority_head_sha256,group,group_trust,incident,external_incident,spent_ids}){
 const verified=H.verifyAuthorityHistory(authority_history);
 assert.ok(hex(external_authority_head_sha256)&&verified.head_sha256===external_authority_head_sha256,'Current authority head anchor mismatch');
 const migrated=authority_history.migration_input.migrated,last=migrated.groups.at(-1).group;
 const authority=authority_history.entries.length?authority_history.entries.at(-1).payload.roster:authority_history.genesis;
 assert.equal(authority.revision,verified.revision);
 exact(group,['entries','roster']);
 assert.ok(migrated.groups.length<E.MAX_GROUPS,'Group capacity');
 assert.ok(Array.isArray(group.entries)&&group.entries.length>=1&&group.entries.length<=C.MAX_ENTRIES,'Successor entry count');
 let total=Buffer.byteLength(JSON.stringify(group));
 for(const r of migrated.groups){total+=Buffer.byteLength(JSON.stringify(r));assert.ok(total<=MAX_TOTAL,'Group history byte budget');}
 assert.deepEqual(group_trust.external_roster,fixed(group.roster),'Successor active roster mismatch');
 const report=C.verifyHistory({...group_trust,entries:group.entries});
 assert.equal(report.storage_id,migrated.pins.storage_id,'Storage identity mismatch');
 exact(external_incident,['id','evidence_sha256']);
 assert.ok(id(external_incident.id)&&hex(external_incident.evidence_sha256),'Independent incident anchor required');
 assert.equal(incident.id,external_incident.id,'Incident identity mismatch');
 assert.equal(incident.evidence_sha256,external_incident.evidence_sha256,'Incident digest mismatch');
 assert.ok(Array.isArray(spent_ids)&&spent_ids.length<=100000&&spent_ids.every(id),'Invalid spent incident IDs');
 assert.ok(!spent_ids.includes(incident.id),'Incident replay');
 const roles=[],challenges=new Set();
 let prior;
 for(let i=0;i<migrated.groups.length;i++){
  const g=migrated.groups[i].group,t=migrated.external_group_trust[i];
  for(let j=0;j<g.entries.length;j++){prior=details(g.entries[j],t.external_bundle_trust[j]);roles.push(...prior.roles);challenges.add(prior.t.external_challenge);}
 }
 for(let j=0;j<group.entries.length;j++){
  const d=details(group.entries[j],group_trust.external_bundle_trust[j]);
  assert.ok(!challenges.has(d.t.external_challenge),'Replica challenge replay across migration');challenges.add(d.t.external_challenge);
  if(j===0)boundary(prior,d);
  roles.push(...d.roles);
 }
 const handoff=E.payloadFor({position:migrated.groups.length+1,previous_sha256:migrated.pins.head_sha256,previous_roster:last.roster,roster:group.roster,report,entries:group.entries});
 const emergency=E.emergencyPayload({handoff,previous_roster:last.roster,roster:group.roster,incident,authority:fixed(authority)});
 for(const w of group.roster.members)for(const m of roles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Checkpoint overlaps historical role');
 for(const w of authority.members)for(const m of [...roles,...group.roster.members])assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Authority overlaps historical role');
 const payload={schema:'palaco.citadel.authority-bound-emergency-successor/1',migration_sha256:verified.migration_sha256,
  authority_genesis_sha256:authority_history.pins.genesis_sha256,authority_head_sha256:verified.head_sha256,authority_revision:verified.revision,
  authority_floor_revision:authority_history.pins.floor_revision,authority_floor_sha256:authority_history.pins.floor_sha256,
  authority_roster_sha256:rosterDigest(authority),emergency,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 return {payload,authority,roster:group.roster,report};
}
function payloadFor(input){return prepare(input).payload;}
function messageFor(role,p){assert.ok(['authority','incoming'].includes(role),'Invalid emergency role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));}
function verifyPair(r,role,p,sigs){
 const members=active(r);assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Emergency signature rejected');}
}
function receiptDigest(receipt){return hash('receipt',receipt);}
function verifyEmergency(input){
 const {payload,authority,roster,report}=prepare(input),r=input.receipt;
 exact(r,['payload','authority_signatures','incoming_signatures']);
 assert.deepEqual(r.payload,payload,'Authority emergency payload mismatch');
 verifyPair(authority,'authority',payload,r.authority_signatures);verifyPair(roster,'incoming',payload,r.incoming_signatures);
 const digest=receiptDigest(r);assert.ok(hex(input.external_receipt_sha256)&&digest===input.external_receipt_sha256,'Independent emergency receipt digest mismatch');
 assert.ok(Array.isArray(input.external_observations)&&input.external_observations.length<=128,'Observation budget');
 const seen=new Map();
 for(const o of input.external_observations){exact(o,['incident_id','receipt_sha256']);assert.ok(id(o.incident_id)&&hex(o.receipt_sha256),'Invalid observation');
 assert.ok(!seen.has(o.incident_id)||seen.get(o.incident_id)===o.receipt_sha256,'Conflicting historical emergency observation');seen.set(o.incident_id,o.receipt_sha256);}
 assert.ok(!seen.has(input.incident.id)||seen.get(input.incident.id)===digest,'Conflicting emergency receipt observation');
 return Object.freeze({...payload,schema:'palaco.citadel.verified-authority-bound-emergency/1',receipt_sha256:digest,
  ledger_sequence:report.ledger_sequence,signatures_verified:4,revoked_checkpoint_ids:Object.freeze(roster.members.filter(m=>m.revoked).map(m=>m.id)),
  authority_freshness_verified:false,incident_truth_verified:false,operational_authority_activated:false,lock_clearance_approved:false,authorization:'DENY',release_approved:false});
}
module.exports={payloadFor,messageFor,receiptDigest,verifyEmergency};
