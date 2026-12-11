'use strict';
// Review-only migration bridge and prospective authority succession register.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const G=require('./github-archive-group-v7180.cjs'),E=require('./github-durable-archive-group-v7181.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-GENESIS-HANDOFF-V7182\0',MAX_TRANSITIONS=16;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain handoff record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected handoff fields');}
const active=r=>r.members.filter(m=>!m.revoked);
function messageFor(role,p){assert.ok(['migration-checkpoint','migration-authority','authority-outgoing','authority-incoming','authority-checkpoint'].includes(role),'Invalid signing role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));}
function verifyPair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Signer identity mismatch');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Handoff signature rejected');}
}
function verifySource(legacy,migrated){
 const a=G.verifyHistory(legacy),b=E.verifyHistory(migrated);
 assert.equal(a.storage_id,b.storage_id,'Storage identity mismatch');assert.equal(a.group_count,b.group_count,'Migration group count mismatch');
 assert.equal(a.ledger_sequence,b.ledger_sequence,'Migration ledger count mismatch');
 assert.equal(b.emergency_transitions,0,'Migration prefix must be regular');
 assert.deepEqual(legacy.external_group_trust,migrated.external_group_trust,'Original trust changed');
 assert.ok(migrated.pins.floor_group>=legacy.pins.floor_group,'Migration floor regression');
 for(let i=0;i<legacy.groups.length;i++){
  const old=legacy.groups[i],record=migrated.groups[i],n=record.group;
  assert.equal(record.kind,'REGULAR','Migration prefix must be regular');
  assert.deepEqual(n.entries,old.entries,'Original checkpoint bytes changed');
  assert.deepEqual(n.roster,old.roster,'Original historical roster changed');
  const {previous_sha256:op,...oldPayload}=old.payload,{previous_sha256:np,...newPayload}=n.payload;
  assert.deepEqual(newPayload,oldPayload,'Original group payload changed');
 }
 return {a,b,checkpoint:legacy.groups.at(-1).roster,authority:migrated.external_authority};
}
function migrationPayload({legacy,migrated,migration_id}){
 assert.ok(typeof migration_id==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(migration_id),'External migration ID required');
 const {a,b,checkpoint,authority}=verifySource(legacy,migrated);
 return {schema:'palaco.citadel.archive-genesis-migration/1',migration_id,storage_id:a.storage_id,
 legacy_genesis_sha256:legacy.pins.genesis_sha256,legacy_head_sha256:a.head_sha256,legacy_floor_group:legacy.pins.floor_group,legacy_floor_sha256:legacy.pins.floor_sha256,
 migrated_genesis_sha256:migrated.pins.genesis_sha256,migrated_head_sha256:b.head_sha256,migrated_floor_group:migrated.pins.floor_group,migrated_floor_sha256:migrated.pins.floor_sha256,
 group_count:a.group_count,ledger_sequence:a.ledger_sequence,checkpoint_roster_sha256:rosterDigest(checkpoint),authority_sha256:governanceDigest(authority),
 original_groups_sha256:hash('legacy',legacy.groups),migrated_groups_sha256:hash('migrated',migrated.groups),
 scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function migrationDigest(receipt){return hash('migration-receipt',receipt);}
function verifyMigration({legacy,migrated,receipt,external_migration_id,external_migration_sha256}){
 exact(receipt,['payload','checkpoint_signatures','authority_signatures']);
 const p=migrationPayload({legacy,migrated,migration_id:external_migration_id});
 assert.deepEqual(receipt.payload,p,'Migration payload mismatch');
 verifyPair(active(legacy.groups.at(-1).roster),'migration-checkpoint',p,receipt.checkpoint_signatures);
 verifyPair(migrated.external_authority,'migration-authority',p,receipt.authority_signatures);
 assert.ok(hex(external_migration_sha256)&&migrationDigest(receipt)===external_migration_sha256,'External migration digest mismatch');
 return Object.freeze({...p,migration_sha256:external_migration_sha256,signatures_verified:4,original_history_preserved:true,authorization:'DENY',release_approved:false});
}
function authorityGenesis(migration,roster){
 assert.equal(roster.revision,1,'Authority genesis revision');assert.ok(roster.members.every(m=>!m.revoked),'Authority genesis revocation');
 return hash('authority-genesis',{migration_sha256:migration.migration_sha256,roster_sha256:rosterDigest(roster)});
}
function successionPayload({migration,previous_sha256,previous,roster}){
 assert.ok(hex(previous_sha256),'Predecessor digest required');transitionPayload(previous,roster);
 const old=new Set(previous.members.map(m=>m.id));assert.ok(roster.members.filter(m=>!old.has(m.id)).every(m=>!m.revoked),'New authority already revoked');
 return {schema:'palaco.citadel.prospective-authority-succession/1',migration_sha256:migration.migration_sha256,
 archive_head_sha256:migration.migrated_head_sha256,previous_sha256,previous_roster_sha256:rosterDigest(previous),roster,
 scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function successionDigest(e){return hash('authority-entry',e);}
function otherRoles(migrated){
 const roles=[...migrated.groups.at(-1).group.roster.members];
 for(let i=0;i<migrated.groups.length;i++)for(let j=0;j<migrated.groups[i].group.entries.length;j++){
  const e=migrated.groups[i].group.entries[j],t=migrated.external_group_trust[i].external_bundle_trust[j];
  const v=JSON.parse(Buffer.from(e.bundle_base64,'base64').toString('utf8'));roles.push(...v.roster);
  for(let k=0;k<v.evidence.archives.length;k++){
   const a=v.evidence.archives[k],c=t.external_archive_trust[k].context;
   roles.push(...a.witnesses,...c.checkpoints,...c.base.genesis.members,...c.base.governance);
   for(const e of c.base.entries)roles.push(...e.transition.payload.roster.members);
   for(const e of JSON.parse(Buffer.from(a.snapshot_base64,'base64').toString('utf8')).entries)roles.push(...e.event.payload.transition.roster.members);
  }
 }
 return roles;
}
function verifyAuthorityHistory({migration_input,genesis,entries,pins,external_observations}){
 const migration=verifyMigration(migration_input),m=migration_input.migrated;
 exact(pins,['genesis_sha256','head_sha256','floor_revision','floor_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(pins[k])),'Independent authority anchors required');
 assert.ok(Array.isArray(entries)&&entries.length<=MAX_TRANSITIONS,'Authority history budget');
 assert.ok(Number.isSafeInteger(pins.floor_revision)&&pins.floor_revision>=1&&pins.floor_revision<=entries.length+1,'Invalid authority floor');
 assert.deepEqual(genesis.members,m.external_authority.map(w=>({...w,revoked:false})),'Initial authority differs from migrated genesis');
 let roster=genesis,head=authorityGenesis(migration,genesis);assert.equal(head,pins.genesis_sha256,'Authority genesis mismatch');
 const positions=new Map([[1,head]]),checkpoint=active(m.groups.at(-1).group.roster);
 for(const e of entries){
  exact(e,['payload','outgoing_signatures','incoming_signatures','checkpoint_signatures']);
  const p=successionPayload({migration,previous_sha256:head,previous:roster,roster:e.payload.roster});assert.deepEqual(e.payload,p,'Authority succession payload mismatch');
  verifyPair(active(roster),'authority-outgoing',p,e.outgoing_signatures);
  verifyPair(active(p.roster),'authority-incoming',p,e.incoming_signatures);
  verifyPair(checkpoint,'authority-checkpoint',p,e.checkpoint_signatures);
  roster=p.roster;head=successionDigest(e);positions.set(roster.revision,head);
 }
 for(const w of roster.members)for(const r of otherRoles(m))assert.ok(w.id!==r.id&&w.spki_sha256!==r.spki_sha256,'Authority overlaps historical role');
 assert.equal(head,pins.head_sha256,'Authority head mismatch');assert.equal(positions.get(pins.floor_revision),pins.floor_sha256,'Authority floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['revision','head_sha256']);assert.ok(Number.isSafeInteger(o.revision)&&hex(o.head_sha256));assert.equal(positions.get(o.revision),o.head_sha256,'Conflicting or future authority observation');}
 return Object.freeze({schema:'palaco.citadel.verified-prospective-authority-history/1',migration_sha256:migration.migration_sha256,head_sha256:head,revision:roster.revision,
  revoked_authority_ids:Object.freeze(roster.members.filter(w=>w.revoked).map(w=>w.id)),signatures_verified:entries.length*6,
  operational_authority_activated:false,existing_emergency_verifier_updated:false,authorization:'DENY',release_approved:false});
}
module.exports={migrationPayload,migrationDigest,messageFor,verifyMigration,authorityGenesis,successionPayload,successionDigest,verifyAuthorityHistory};
