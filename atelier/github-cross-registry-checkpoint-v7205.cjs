'use strict';
// A single signed checkpoint across an independently specified set of registries.
// Not a global consensus protocol, external custody proof, or authority grant.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const R=require('./github-durable-differential-witness-v7204.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-CROSS-REGISTRY-V7205\0',MAX_REGISTRIES=8,MAX_RECORDS=8*R.MAX_RECORDS;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,o)=>sha(DOMAIN+kind+'\0'+JSON.stringify(o));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain checkpoint record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected checkpoint fields');}
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Checkpoint witness overlaps historical role');}
function catalogDigest(catalog){
 assert.ok(Array.isArray(catalog)&&catalog.length>=1&&catalog.length<=MAX_REGISTRIES,'Registry catalog budget');
 let last='';
 for(const c of catalog){
  exact(c,['policy','witnesses','pins']);const g=R.genesisFor(c.policy);
  assert.ok(c.policy.registry_id>last,'Registry catalog order or duplicate identity');last=c.policy.registry_id;
  assert.equal(governanceDigest(c.witnesses),c.policy.witness_roster_sha256,'Registry witness roster mismatch');
  exact(c.pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
  assert.equal(c.pins.genesis_sha256,g,'Catalog genesis mismatch');
  assert.ok(hex(c.pins.head_sha256)&&hex(c.pins.floor_sha256)&&Number.isSafeInteger(c.pins.floor_position)&&c.pins.floor_position>=0&&c.pins.floor_position<=R.MAX_RECORDS,'Invalid catalog pins');
 }
 return hash('catalog',catalog);
}
function payloadFor({histories,checkpoint_witnesses,trust}){
 exact(trust,['catalog','catalog_sha256','checkpoint_roster_sha256','challenge','excluded_roles']);
 assert.equal(catalogDigest(trust.catalog),trust.catalog_sha256,'Independent catalog digest mismatch');
 assert.ok(hex(trust.challenge)&&hex(trust.checkpoint_roster_sha256),'Independent checkpoint trust required');
 assert.equal(governanceDigest(checkpoint_witnesses),trust.checkpoint_roster_sha256,'Independent checkpoint roster mismatch');
 assert.ok(Array.isArray(trust.excluded_roles)&&trust.excluded_roles.length<=256,'Excluded role budget');
 const ids=new Set(),keys=new Set();
 for(const m of trust.excluded_roles){exact(m,['id','spki_sha256']);assert.ok(typeof m.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(m.id)&&hex(m.spki_sha256),'Invalid excluded role');assert.ok(!ids.has(m.id)&&!keys.has(m.spki_sha256),'Duplicate excluded role');ids.add(m.id);keys.add(m.spki_sha256);}
 separate(checkpoint_witnesses,trust.excluded_roles);
 assert.ok(Array.isArray(histories)&&histories.length===trust.catalog.length,'Registry catalog coverage mismatch');
 const challenges=new Set(),jobs=new Set(),receipts=new Set(),index=[],registers=[];
 for(let i=0;i<histories.length;i++){
  const h=histories[i],c=trust.catalog[i];exact(h,['policy','records','anchors','pins','external_observations']);
  assert.deepEqual(h.policy,c.policy,'Registry catalog policy mismatch');assert.deepEqual(h.pins,c.pins,'Registry catalog pin mismatch');
  separate(checkpoint_witnesses,[...c.witnesses,...c.policy.excluded_roles]);
  const r=R.verifyHistory(h);
  for(const entry of h.records){
   assert.ok(!challenges.has(entry.challenge),'Cross-registry challenge replay');
   assert.ok(!jobs.has(entry.job_identity),'Cross-registry CI job conflict');
   assert.ok(!receipts.has(entry.receipt_sha256),'Cross-registry receipt replay');
   assert.notEqual(entry.challenge,trust.challenge,'Checkpoint challenge overlaps registry challenge');
   challenges.add(entry.challenge);jobs.add(entry.job_identity);receipts.add(entry.receipt_sha256);
   index.push({registry_id:c.policy.registry_id,position:entry.position,challenge:entry.challenge,job_identity:entry.job_identity,receipt_sha256:entry.receipt_sha256,record_sha256:R.recordDigest(entry)});
  }
  registers.push({registry_id:c.policy.registry_id,position:r.position,head_sha256:r.head_sha256,genesis_sha256:c.pins.genesis_sha256,floor_position:c.pins.floor_position,floor_sha256:c.pins.floor_sha256,
   anchors_sha256:hash('anchors',h.anchors),observations_sha256:hash('observations',h.external_observations)});
 }
 assert.ok(index.length<=MAX_RECORDS,'Combined record budget');
 return {schema:'palaco.citadel.signed-cross-registry-checkpoint/1',catalog_sha256:trust.catalog_sha256,checkpoint_roster_sha256:trust.checkpoint_roster_sha256,
 excluded_roles_sha256:hash('excluded-roles',trust.excluded_roles),registers,index_sha256:hash('index',index),record_count:index.length,challenge:trust.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(witness,payload){
 exact(witness,['id','spki_sha256','public_key_pem']);assert.ok(typeof witness.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(witness.id)&&hex(witness.spki_sha256),'Invalid checkpoint witness identity');
 return Buffer.from(DOMAIN+'checkpoint\0'+witness.id+'\0'+witness.spki_sha256+'\0'+JSON.stringify(payload));
}
function receiptDigest(r){return hash('receipt',r);}
function verifyCheckpoint({histories,checkpoint_witnesses,trust,receipt,external_receipt_sha256,external_observations}){
 const p=payloadFor({histories,checkpoint_witnesses,trust});exact(receipt,['payload','signatures']);assert.deepEqual(receipt.payload,p,'Checkpoint payload mismatch');
 assert.ok(Array.isArray(receipt.signatures)&&receipt.signatures.length===2,'Two checkpoint signatures required');
 for(let i=0;i<2;i++){
  const m=checkpoint_witnesses[i],s=receipt.signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong checkpoint signer');assert.equal(s.spki_sha256,m.spki_sha256,'Checkpoint key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid checkpoint signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature,'Noncanonical checkpoint signature');
  assert.ok(crypto.verify(null,messageFor(m,p),crypto.createPublicKey(m.public_key_pem),b),'Checkpoint signature rejected');
 }
 const digest=receiptDigest(receipt);assert.ok(hex(external_receipt_sha256)&&digest===external_receipt_sha256,'Independent checkpoint receipt mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Checkpoint observation budget');
 for(const o of external_observations){assert.deepEqual(o,receipt,'Conflicting checkpoint observation');}
 return Object.freeze({schema:'palaco.citadel.verified-cross-registry-checkpoint/1',receipt_sha256:digest,catalog_sha256:p.catalog_sha256,index_sha256:p.index_sha256,
 registry_count:p.registers.length,record_count:p.record_count,checkpoint_signatures_verified:2,source_signatures_verified:2*p.record_count,
 declared_registry_coverage_verified:true,cross_registry_replay_checked:true,global_registry_completeness_verified:false,checkpoint_history_continuity_verified:false,challenge_freshness_verified:false,
 independent_organizations_verified:false,external_anchor_persistence_verified:false,github_origin_cryptographically_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_REGISTRIES,MAX_RECORDS,catalogDigest,payloadFor,messageFor,receiptDigest,verifyCheckpoint});
