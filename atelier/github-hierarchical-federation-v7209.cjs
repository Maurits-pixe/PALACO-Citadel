'use strict';
// Bounded hierarchy of completely replayed member federations. No global consensus.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const M=require('./github-federation-membership-v7208.cjs'),C=require('./github-cross-registry-checkpoint-v7205.cjs'),R=require('./github-durable-differential-witness-v7204.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-HIERARCHY-V7209\0',MAX_FEDERATIONS=8,MAX_REGISTRIES=MAX_FEDERATIONS*C.MAX_REGISTRIES,MAX_RECORDS=MAX_REGISTRIES*R.MAX_RECORDS;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain hierarchical record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected hierarchy fields');}
function catalogDigest(catalog){
 assert.ok(Array.isArray(catalog)&&catalog.length>=1&&catalog.length<=MAX_FEDERATIONS,'Federation catalog budget');
 let last='';const worlds=new Set();
 for(const c of catalog){
  exact(c,['federation_id','world_id','base_receipt_sha256','pins']);assert.ok(id(c.federation_id)&&c.federation_id>last,'Federation catalog order or duplicate');last=c.federation_id;
  assert.ok(id(c.world_id)&&!worlds.has(c.world_id),'Duplicate or invalid world identity');worlds.add(c.world_id);
  assert.ok(hex(c.base_receipt_sha256),'Independent base receipt required');exact(c.pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
  assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(c.pins[k]))&&Number.isSafeInteger(c.pins.floor_position)&&c.pins.floor_position>=0&&c.pins.floor_position<=M.MAX_RECORDS,'Invalid federation pins');
 }
 return hash('catalog',catalog);
}
function payloadFor({histories,witnesses,trust}){
 exact(trust,['hierarchy_id','catalog','catalog_sha256','witness_roster_sha256','challenge','excluded_roles']);
 assert.ok(id(trust.hierarchy_id)&&hex(trust.challenge),'Invalid hierarchy identity or challenge');
 assert.equal(catalogDigest(trust.catalog),trust.catalog_sha256,'Independent catalog mismatch');
 assert.equal(governanceDigest(witnesses),trust.witness_roster_sha256,'Independent hierarchy roster mismatch');
 assert.ok(Array.isArray(trust.excluded_roles)&&trust.excluded_roles.length<=256,'Excluded role budget');
 const excludedIds=new Set(),excludedKeys=new Set();
 for(const m of trust.excluded_roles){exact(m,['id','spki_sha256']);assert.ok(id(m.id)&&hex(m.spki_sha256)&&!excludedIds.has(m.id)&&!excludedKeys.has(m.spki_sha256),'Invalid or duplicate excluded role');excludedIds.add(m.id);excludedKeys.add(m.spki_sha256);}
 for(const w of witnesses)assert.ok(!excludedIds.has(w.id)&&!excludedKeys.has(w.spki_sha256),'Hierarchy witness overlaps excluded role');
 assert.ok(Array.isArray(histories)&&histories.length===trust.catalog.length,'Federation catalog coverage mismatch');
 const registers=new Set(),challenges=new Set(),jobs=new Set(),receipts=new Set(),admissions=new Set(),roleIds=new Map(),roleKeys=new Map(),index=[],members=[];
 function unique(set,k,message){assert.ok(!set.has(k),message);set.add(k);}
 for(let i=0;i<histories.length;i++){
  const h=histories[i],c=trust.catalog[i];exact(h,['base','external_base_receipt_sha256','records','snapshots','external_admissions','pins','external_observations']);
  assert.equal(h.base.base.policy.federation_id,c.federation_id,'Federation identity mismatch');
  assert.equal(h.external_base_receipt_sha256,c.base_receipt_sha256,'Base receipt mismatch');assert.deepEqual(h.pins,c.pins,'Federation pin mismatch');
  const r=M.verifyHistory(h),latest=h.snapshots.at(-1)??h.base.snapshot;
  const localChallenges=new Set([...h.base.base.snapshots.map(s=>s.trust.challenge),h.base.challenge,h.base.snapshot.trust.challenge]);
  const localAdmissions=[h.base.admission.id];
  for(const entry of h.records){localChallenges.add(entry.payload.change.challenge);localChallenges.add(entry.payload.checkpoint_challenge);if(entry.payload.change.kind==='ADMIT')localAdmissions.push(entry.payload.change.admission.id);}
  const roles=[...h.base.base.policy.checkpoint_witnesses,...latest.trust.catalog.flatMap(x=>x.witnesses)];
  const exclusions=[...h.base.base.policy.excluded_roles,...latest.trust.catalog.flatMap(x=>x.policy.excluded_roles)];
  for(const m of [...roles,...exclusions])for(const w of witnesses)assert.ok(m.id!==w.id&&m.spki_sha256!==w.spki_sha256,'Hierarchy witness overlaps member role');
  for(const m of roles){
   assert.ok(!roleIds.has(m.id)||roleIds.get(m.id)===c.federation_id,'Cross-federation signer identity conflict');
   assert.ok(!roleKeys.has(m.spki_sha256)||roleKeys.get(m.spki_sha256)===c.federation_id,'Cross-federation signer key conflict');
   roleIds.set(m.id,c.federation_id);roleKeys.set(m.spki_sha256,c.federation_id);
  }
  for(const reg of latest.histories){
   unique(registers,reg.policy.registry_id,'Cross-federation register identity conflict');
   for(const e of reg.records){
    localChallenges.add(e.challenge);unique(jobs,e.job_identity,'Cross-federation CI job conflict');unique(receipts,e.receipt_sha256,'Cross-federation receipt replay');
    index.push({federation_id:c.federation_id,world_id:c.world_id,registry_id:reg.policy.registry_id,position:e.position,record_sha256:R.recordDigest(e),challenge:e.challenge,job_identity:e.job_identity,receipt_sha256:e.receipt_sha256});
   }
  }
  for(const ch of localChallenges){assert.notEqual(ch,trust.challenge,'Hierarchy challenge overlaps history');unique(challenges,ch,'Cross-federation challenge replay');}
  for(const a of localAdmissions)unique(admissions,a,'Cross-federation admission identity replay');
  members.push({federation_id:c.federation_id,world_id:c.world_id,head_sha256:r.head_sha256,position:r.position,base_receipt_sha256:c.base_receipt_sha256,registry_count:r.registry_count,record_count:r.record_count,
   catalog_sha256:latest.trust.catalog_sha256,used_challenges_sha256:hash('challenges',[...localChallenges].sort()),admission_ids_sha256:hash('admissions',localAdmissions),observations_sha256:hash('observations',h.external_observations)});
 }
 assert.ok(registers.size<=MAX_REGISTRIES&&index.length<=MAX_RECORDS,'Combined hierarchy budget');
 return {schema:'palaco.citadel.hierarchical-federation/1',hierarchy_id:trust.hierarchy_id,catalog_sha256:trust.catalog_sha256,witness_roster_sha256:trust.witness_roster_sha256,excluded_roles_sha256:hash('excluded-roles',trust.excluded_roles),
 members,index_sha256:hash('index',index),registry_count:registers.size,record_count:index.length,challenge_count:challenges.size,admission_count:admissions.size,challenge:trust.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'hierarchy\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function receiptDigest(r){return hash('receipt',r);}
function verifyHierarchy({histories,witnesses,trust,receipt,external_receipt_sha256,external_observations}){
 const p=payloadFor({histories,witnesses,trust});exact(receipt,['payload','signatures']);assert.deepEqual(receipt.payload,p,'Hierarchy payload mismatch');
 assert.ok(Array.isArray(receipt.signatures)&&receipt.signatures.length===2,'Two hierarchy signatures required');
 for(let i=0;i<2;i++){
  const w=witnesses[i],s=receipt.signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Wrong hierarchy signer');assert.equal(s.spki_sha256,w.spki_sha256,'Hierarchy key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid hierarchy signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Hierarchy signature rejected');
 }
 const digest=receiptDigest(receipt);assert.ok(hex(external_receipt_sha256)&&digest===external_receipt_sha256,'Independent hierarchy receipt mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');for(const o of external_observations)assert.deepEqual(o,receipt,'Conflicting hierarchy observation');
 return Object.freeze({schema:'palaco.citadel.verified-hierarchical-federation/1',receipt_sha256:digest,catalog_sha256:p.catalog_sha256,index_sha256:p.index_sha256,federation_count:p.members.length,registry_count:p.registry_count,record_count:p.record_count,
 challenge_count:p.challenge_count,admission_count:p.admission_count,hierarchy_signatures_verified:2,declared_catalog_coverage_verified:true,cross_federation_conflict_checks_verified:true,global_completeness_verified:false,
 hierarchical_history_continuity_verified:false,scale_load_test_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_FEDERATIONS,MAX_REGISTRIES,MAX_RECORDS,catalogDigest,payloadFor,messageFor,receiptDigest,verifyHierarchy});
