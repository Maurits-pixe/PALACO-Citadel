'use strict';
// Independent review witnesses attest a supplied inventory, not live owner liveness.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const R=require('./github-resource-recovery-v7216.cjs'),L=require('./github-resource-lifecycle-v7217.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-RESOURCE-CUSTODY-V7218\0',MAX_BYTES=512*1024,MAX_ENTRIES=512;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),nameOk=x=>typeof x==='string'&&/^palaco-v7215-[a-f0-9]{32}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain custody record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected custody fields');}
function identity(o){exact(o,['dev','ino']);for(const k of ['dev','ino'])assert.ok(typeof o[k]==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(o[k]),'Invalid filesystem identity');}
function equalId(a,b){return a.dev===b.dev&&a.ino===b.ino;}
function inventoryDigest(inventory){return hash('inventory',inventory);}
function prepare({history,inventory,witnesses,trust}){
 exact(trust,['journal_head_sha256','inventory_sha256','witness_roster_sha256','challenge','excluded_roles']);
 for(const k of ['journal_head_sha256','inventory_sha256','witness_roster_sha256','challenge'])assert.ok(hex(trust[k]),'Independent custody anchor required');
 const h=R.verifyHistory(history),p=history.policy;
 assert.equal(h.head_sha256,trust.journal_head_sha256,'Independent journal head mismatch');
 assert.equal(governanceDigest(witnesses),trust.witness_roster_sha256,'Independent custody roster mismatch');
 assert.ok(Array.isArray(trust.excluded_roles)&&trust.excluded_roles.length<=256,'Excluded role budget');
 const ids=new Set(),keys=new Set();
 for(const x of trust.excluded_roles){exact(x,['id','spki_sha256']);assert.ok(typeof x.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(x.id)&&hex(x.spki_sha256)&&!ids.has(x.id)&&!keys.has(x.spki_sha256),'Invalid excluded role');ids.add(x.id);keys.add(x.spki_sha256);}
 for(const w of witnesses){assert.ok(!ids.has(w.id)&&!keys.has(w.spki_sha256),'Custody witness overlaps excluded role');for(const j of p.witnesses)assert.ok(w.id!==j.id&&w.spki_sha256!==j.spki_sha256,'Custody witness overlaps journal role');}
 assert.ok(!history.records.some(r=>r.payload.event.challenge===trust.challenge),'Custody challenge overlaps journal');
 exact(inventory,['boot_id','delegated_parent','parent_identity','lifecycle_lock_present','journal_lock_present','groups','creation_receipts']);
 assert.equal(inventory.boot_id,p.boot_id,'Boot identity mismatch');assert.equal(inventory.delegated_parent,p.delegated_parent,'Delegated parent mismatch');assert.deepEqual(inventory.parent_identity,p.parent_identity,'Parent identity mismatch');
 for(const k of ['lifecycle_lock_present','journal_lock_present'])assert.equal(typeof inventory[k],'boolean','Invalid lock observation');
 assert.ok(Array.isArray(inventory.groups)&&inventory.groups.length<=MAX_ENTRIES&&Array.isArray(inventory.creation_receipts)&&inventory.creation_receipts.length<=MAX_ENTRIES,'Inventory budget');
 assert.ok(Buffer.byteLength(JSON.stringify(inventory))<=MAX_BYTES,'Inventory byte budget');
 assert.equal(inventoryDigest(inventory),trust.inventory_sha256,'Independent inventory mismatch');
 const events=new Map(),groups=new Map(),receipts=new Map();
 for(const r of history.records){const e=r.payload.event;if(e.kind==='INTENT')events.set(e.group_name,{intent:r,binding:null});else events.get(e.group_name).binding=r;}
 let last='';
 for(const o of inventory.groups){exact(o,['group_name','group_identity','populated']);assert.ok(nameOk(o.group_name)&&o.group_name>last,'Inventory group order or duplicate');last=o.group_name;identity(o.group_identity);assert.ok(o.populated===null||typeof o.populated==='boolean','Invalid population state');groups.set(o.group_name,o);}
 last='';
 for(const x of inventory.creation_receipts){
  exact(x,['group_name','receipt','receipt_sha256']);assert.ok(nameOk(x.group_name)&&x.group_name>last,'Receipt order or duplicate');last=x.group_name;
  assert.ok(hex(x.receipt_sha256)&&L.receiptDigest(x.receipt)===x.receipt_sha256,'Creation receipt digest mismatch');receipts.set(x.group_name,x);
 }
 const entries=[];
 for(const n of [...new Set([...events.keys(),...groups.keys(),...receipts.keys()])].sort()){
  const e=events.get(n),g=groups.get(n),x=receipts.get(n);let status,receiptValid=false;
  if(e&&x){
   const rec=x.receipt;identity(rec.group_identity);
   assert.deepEqual(rec,L.creationReceipt(p,e.intent,rec.group_identity),'Creation receipt intent mismatch');
   receiptValid=true;
  }
  if(!e)status=x?'UNREGISTERED_RECEIPT':'UNKNOWN_GROUP';
  else if(e.binding&&(!x||!receiptValid))status='BOUND_RECEIPT_MISSING';
  else if(e.binding&& !equalId(e.binding.payload.event.group_identity,x.receipt.group_identity))status='BINDING_RECEIPT_CONFLICT';
  else if(g&&x&&!equalId(g.group_identity,x.receipt.group_identity))status='LIVE_IDENTITY_CONFLICT';
  else if(!g)status=e.binding?'BOUND_NOT_PRESENT':x?'CREATED_NOT_PRESENT':'INTENT_NOT_PRESENT';
  else if(!x)status='UNBOUND_CREATION_UNPROVEN';
  else if(g.populated===null)status='POPULATION_UNVERIFIED';
  else if(g.populated)status='POPULATED_REVIEW_REQUIRED';
  else status=e.binding?'BOUND_EMPTY_REVIEW':'CREATED_PENDING_BIND';
  entries.push({group_name:n,status,creation_receipt_sha256:x?.receipt_sha256??null,cleanup_authorized:false,worker_execution_authorized:false});
 }
 return {schema:'palaco.citadel.resource-custody/1',journal_id:p.journal_id,journal_head_sha256:h.head_sha256,inventory_sha256:trust.inventory_sha256,witness_roster_sha256:trust.witness_roster_sha256,
 excluded_roles_sha256:hash('exclusions',trust.excluded_roles),challenge:trust.challenge,entries_sha256:hash('entries',entries),entry_count:entries.length,
 lifecycle_lock_present:inventory.lifecycle_lock_present,journal_lock_present:inventory.journal_lock_present,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function payloadFor(input){return prepare(input);}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'custody\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function receiptDigest(r){return hash('receipt',r);}
function verifyCustody(input){
 const p=prepare(input),r=input.receipt;exact(r,['payload','signatures']);assert.deepEqual(r.payload,p,'Custody payload mismatch');
 assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two custody signatures required');
 for(let i=0;i<2;i++){
  const w=input.witnesses[i],s=r.signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Wrong custody signer');assert.equal(s.spki_sha256,w.spki_sha256,'Custody key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid custody signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Custody signature rejected');
 }
 const d=receiptDigest(r);assert.ok(hex(input.external_receipt_sha256)&&d===input.external_receipt_sha256,'Independent custody receipt mismatch');
 assert.ok(Array.isArray(input.external_observations)&&input.external_observations.length<=128,'Observation budget');
 for(const o of input.external_observations)assert.deepEqual(o,r,'Conflicting custody observation');
 return Object.freeze({schema:'palaco.citadel.verified-resource-custody/1',receipt_sha256:d,journal_head_sha256:p.journal_head_sha256,inventory_sha256:p.inventory_sha256,entries_sha256:p.entries_sha256,entry_count:p.entry_count,
 custody_signatures_verified:2,inventory_binding_verified:true,journal_role_separation_verified:true,lifecycle_lock_present:p.lifecycle_lock_present,journal_lock_present:p.journal_lock_present,
 live_kernel_inventory_verified:false,owner_liveness_verified:false,inventory_completeness_verified:false,challenge_freshness_verified:false,external_anchor_persistence_verified:false,
 cleanup_authorized:false,lock_clearance_approved:false,worker_execution_authorized:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_BYTES,MAX_ENTRIES,inventoryDigest,payloadFor,messageFor,receiptDigest,verifyCustody});
