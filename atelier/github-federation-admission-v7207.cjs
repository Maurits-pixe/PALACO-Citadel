'use strict';
// A single prospective catalog admission. No operational authority or removal.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const S=require('./github-federation-checkpoint-succession-v7206.cjs'),C=require('./github-cross-registry-checkpoint-v7205.cjs'),R=require('./github-durable-differential-witness-v7204.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-FEDERATION-ADMISSION-V7207\0',MAX_BYTES=64*1024;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain admission record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected admission fields');}
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Incoming witness overlaps historical role');}
function prepare(input){
 const {base,external_base_head_sha256,snapshot,admission,external_admission,challenge}=input;
 const b=S.verifyHistory(base);assert.ok(hex(external_base_head_sha256)&&b.head_sha256===external_base_head_sha256,'Independent base head mismatch');
 assert.ok(b.position>0,'Verified predecessor checkpoint required');
 const previous=base.snapshots.at(-1),policy=base.policy;
 exact(admission,['id','registry_id','evidence_sha256']);assert.ok(typeof admission.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(admission.id)&&hex(admission.evidence_sha256),'Invalid admission evidence');
 exact(external_admission,['id','registry_id','evidence_sha256']);assert.deepEqual(external_admission,admission,'Independent admission anchor mismatch');
 assert.ok(hex(challenge),'Independent admission challenge required');
 const used=new Set(base.snapshots.map(s=>s.trust.challenge));
 for(const h of previous.histories)for(const r of h.records)used.add(r.challenge);
 assert.ok(!used.has(challenge),'Admission challenge replay');
 assert.ok(!used.has(snapshot.trust.challenge)&&snapshot.trust.challenge!==challenge,'Successor checkpoint challenge replay');
 assert.deepEqual(snapshot.checkpoint_witnesses,policy.checkpoint_witnesses,'Checkpoint roster changed');
 assert.deepEqual(snapshot.trust.excluded_roles,policy.excluded_roles,'Exclusion policy changed');
 const r=C.verifyCheckpoint(snapshot);
 const oldCatalog=previous.trust.catalog,newCatalog=snapshot.trust.catalog;
 assert.equal(newCatalog.length,oldCatalog.length+1,'Exactly one registry admission required');
 const oldIds=new Set(oldCatalog.map(c=>c.policy.registry_id));
 assert.ok(!oldIds.has(admission.registry_id),'Registry identity already registered');
 const fresh=newCatalog.filter(c=>!oldIds.has(c.policy.registry_id));
 assert.equal(fresh.length,1,'Registry replacement or omission');
 const incoming=fresh[0];assert.equal(incoming.policy.registry_id,admission.registry_id,'Admission registry identity mismatch');
 for(const c of oldCatalog){
  const i=newCatalog.findIndex(n=>n.policy.registry_id===c.policy.registry_id),j=oldCatalog.indexOf(c);
  assert.ok(i>=0,'Historical registry omitted');assert.deepEqual(newCatalog[i],c,'Historical catalog entry changed');
  assert.deepEqual(snapshot.histories[i],previous.histories[j],'Historical registry evidence changed');
 }
 const i=newCatalog.indexOf(incoming),h=snapshot.histories[i],g=R.genesisFor(incoming.policy);
 assert.deepEqual(h.records,[],'Incoming register must be empty');assert.deepEqual(h.anchors,[],'Incoming register has anchors');
 assert.deepEqual(h.external_observations,[],'Incoming register has observations');
 assert.deepEqual(h.pins,{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},'Incoming genesis pins mismatch');
 separate(incoming.witnesses,[...policy.checkpoint_witnesses,...policy.excluded_roles,...oldCatalog.flatMap(c=>[...c.witnesses,...c.policy.excluded_roles])]);
 assert.equal(r.record_count,b.record_count,'Admission must preserve evidence count');
 const nextPolicy={...policy,catalog:newCatalog.map(c=>({policy:c.policy,witnesses:c.witnesses}))};
 const nextGenesis=S.genesisFor(nextPolicy);
 const payload={schema:'palaco.citadel.federation-admission/1',federation_id:policy.federation_id,base_genesis_sha256:base.pins.genesis_sha256,base_head_sha256:b.head_sha256,base_position:b.position,
 previous_catalog_sha256:previous.trust.catalog_sha256,next_catalog_sha256:r.catalog_sha256,next_policy_genesis_sha256:nextGenesis,
 successor_checkpoint_sha256:r.receipt_sha256,successor_index_sha256:r.index_sha256,incoming_registry_genesis_sha256:g,incoming_roster_sha256:governanceDigest(incoming.witnesses),
 checkpoint_roster_sha256:governanceDigest(policy.checkpoint_witnesses),admission,challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 assert.ok(Buffer.byteLength(JSON.stringify(payload))<=MAX_BYTES,'Admission payload budget');
 return {payload,incoming,nextPolicy};
}
function payloadFor(input){return prepare(input).payload;}
function messageFor(role,w,p){
 assert.ok(['checkpoint','incoming'].includes(role),'Invalid admission role');exact(w,['id','spki_sha256','public_key_pem']);
 return Buffer.from(DOMAIN+role+'\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));
}
function pair(keys,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2,'Two admission signatures required');
 for(let i=0;i<2;i++){const m=keys[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong admission signer');assert.equal(s.spki_sha256,m.spki_sha256,'Admission key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid admission signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,m,p),crypto.createPublicKey(m.public_key_pem),b),'Admission signature rejected');}
}
function receiptDigest(r){return hash('receipt',r);}
function verifyAdmission(input){
 const {payload:p,incoming,nextPolicy}=prepare(input),r=input.receipt;
 exact(r,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_BYTES,'Admission receipt budget');assert.deepEqual(r.payload,p,'Admission payload mismatch');
 exact(r.signatures,['checkpoint','incoming']);pair(input.base.policy.checkpoint_witnesses,'checkpoint',p,r.signatures.checkpoint);pair(incoming.witnesses,'incoming',p,r.signatures.incoming);
 const digest=receiptDigest(r);assert.ok(hex(input.external_receipt_sha256)&&digest===input.external_receipt_sha256,'Independent admission receipt mismatch');
 assert.ok(Array.isArray(input.external_observations)&&input.external_observations.length<=128,'Observation budget');
 for(const o of input.external_observations)assert.deepEqual(o,r,'Conflicting admission observation');
 return Object.freeze({schema:'palaco.citadel.verified-federation-admission/1',receipt_sha256:digest,base_head_sha256:p.base_head_sha256,registry_id:p.admission.registry_id,registry_count:nextPolicy.catalog.length,
 next_policy_genesis_sha256:p.next_policy_genesis_sha256,admission_signatures_verified:4,successor_checkpoint_signatures_verified:2,historical_evidence_preserved:true,
 membership_removal_approved:false,admission_history_continuity_verified:false,global_registry_completeness_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_BYTES,payloadFor,messageFor,receiptDigest,verifyAdmission});
