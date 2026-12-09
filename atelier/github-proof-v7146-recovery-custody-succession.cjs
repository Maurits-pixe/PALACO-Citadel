'use strict';
// v7.146 — single immutable archive, dual-signed custody succession.
// Original v7.145 statements do not sign ledger positions. New role-separated
// transition signatures bind each position to both outgoing and incoming witnesses.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {MAX_ARCHIVE_BYTES}=require('./github-proof-v7144-portable-historical-recovery-archive.cjs');
const {verifyArchiveCustody}=require('./github-proof-v7145-dual-signed-recovery-archive.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-RECOVERY-CUSTODY-SUCCESSION-V7146\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const MAX_ENTRIES=16;
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
function plain(o){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain succession record required');}
function fields(o,keys){plain(o);assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected succession fields');}
function positionFor({sequence,previous_sha256,current,previous}){
 assert.ok(Number.isSafeInteger(sequence)&&sequence>=1&&sequence<=MAX_ENTRIES,'Invalid succession sequence');
 assert.ok(isSha(previous_sha256),'Invalid succession predecessor');
 assert.equal(current.authorization,'DENY');assert.equal(current.release_approved,false);
 assert.equal(current.lock_clearance_approved,false);
 return {schema:'palaco.citadel.atelier.recovery-custody-succession-position/1',
  sequence,previous_sha256,archive_sha256:current.archive_sha256,snapshot_sha256:current.snapshot_sha256,
  previous_custody_sha256:previous?previous.custody_sha256:null,
  previous_custodian_id:previous?previous.custodian_id:null,
  custody_sha256:current.custody_sha256,custody_id:current.custody_id,custodian_id:current.custodian_id,
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',release_approved:false,
  lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function verifyRole(position,role,signatures,witnesses){
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Exactly two '+role+' succession signatures required');
 const roster=new Map(witnesses.map(w=>[w.id,w])),seen=new Set();
 const data=Buffer.concat([Buffer.from(DOMAIN+role+'\0'),Buffer.from(canonical(position))]);
 for(const s of signatures){
  fields(s,['witness_id','spki_sha256','signature']);
  const w=roster.get(s.witness_id);
  assert.ok(w&&!seen.has(s.witness_id),'Untrusted or repeated '+role+' succession signer');
  seen.add(s.witness_id);
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Ed25519 succession signer required');
  assert.equal(s.spki_sha256,fingerprint(key),'Succession signer SPKI mismatch');
  assert.equal(s.spki_sha256,w.spki_sha256,'Succession signer differs from original witness');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid succession signature encoding');
  const sig=Buffer.from(s.signature,'base64url');
  assert.ok(sig.length===64&&sig.toString('base64url')===s.signature,'Noncanonical succession signature');
  assert.ok(crypto.verify(null,data,key,sig),'Invalid '+role+' succession signature');
 }
}
function entryDigest(entry){
 fields(entry,['position','custody','incoming_signatures','outgoing_signatures']);
 return sha(DOMAIN+canonical(entry));
}
function verifyCustodySuccession({bytes,trust,entries,pins,external_custody_anchors,external_observations}){
 assert.ok(Buffer.isBuffer(bytes)&&Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype&&bytes.length>0&&bytes.length<=MAX_ARCHIVE_BYTES,'Bounded ordinary succession archive required');
 const copy=Buffer.from(bytes);
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded nonempty succession history required');
 fields(pins,['genesis_sha256','head_sha256','floor_sequence','floor_sha256']);
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent succession genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1&&pins.floor_sequence<=MAX_ENTRIES,'Invalid independent succession head/floor');
 plain(external_custody_anchors);
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded independent custody observations required');
 const observed=new Map();
 for(const o of external_observations){
  fields(o,['custody_id','custody_sha256']);
  assert.ok(isId(o.custody_id)&&isSha(o.custody_sha256),'Invalid external custody observation');
  assert.ok(!observed.has(o.custody_id)||observed.get(o.custody_id)===o.custody_sha256,'Historical custody split view');
  observed.set(o.custody_id,o.custody_sha256);
 }
 let head=GENESIS_SHA256,prior=null,priorWitnesses=null,floorSeen=false;
 const spent=new Set(),usedKeys=new Set(),reports=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];fields(entry,['position','custody','incoming_signatures','outgoing_signatures']);
  const ev=entry.custody;fields(ev,['payload','witnesses','attestations']);
  const id=ev.payload?.custody_id;
  assert.ok(isId(id)&&!spent.has(id),'Invalid or replayed historical custody ID');
  assert.ok(Object.hasOwn(external_custody_anchors,id),'Missing independent custody anchor');
  const anchor=external_custody_anchors[id];
  fields(anchor,['custodian_id','witness_pins','custody_sha256']);
  const current=verifyArchiveCustody({bytes:copy,trust,...ev,external_custody_id:id,
   external_custodian_id:anchor.custodian_id,external_witness_pins:anchor.witness_pins,
   external_custody_sha256:anchor.custody_sha256,spent_ids:[...spent],
   external_observations:external_observations.filter(o=>o.custody_id===id)});
  assert.deepEqual(entry.position,positionFor({sequence:i+1,previous_sha256:head,current,previous:prior}),
   'Succession position differs from independently verified custody history');
  for(const key of current.witness_pins)assert.ok(!usedKeys.has(key),'Historical custody witness key reuse');
  if(prior){
   assert.notEqual(current.custodian_id,prior.custodian_id,'Succession requires distinct incoming custodian');
   verifyRole(entry.position,'OUTGOING',entry.outgoing_signatures,priorWitnesses);
  }else assert.deepEqual(entry.outgoing_signatures,[],'Genesis cannot have outgoing signatures');
  verifyRole(entry.position,'INCOMING',entry.incoming_signatures,ev.witnesses);
  const digest=entryDigest(entry);
  if(i+1===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent custody succession rollback floor mismatch');floorSeen=true;
  }
  reports.push(Object.freeze({sequence:i+1,custody_id:id,custodian_id:current.custodian_id,
   custody_sha256:current.custody_sha256,entry_sha256:digest,
   incoming_witnesses_verified:2,outgoing_witnesses_verified:prior?2:0}));
  for(const key of current.witness_pins)usedKeys.add(key);
  spent.add(id);head=digest;prior=current;priorWitnesses=ev.witnesses;
 }
 assert.ok(floorSeen,'Custody succession below independent rollback floor');
 assert.equal(head,pins.head_sha256,'Independent latest custody succession head mismatch');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-recovery-custody-succession/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:head,floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  archive_sha256:prior.archive_sha256,snapshot_sha256:prior.snapshot_sha256,custody_count:reports.length,
  custodians:Object.freeze(reports),historically_locked_storage_ids:prior.historically_locked_storage_ids,
  physical_delivery_verified:false,current_lock_state_verified:false,review_only_verified:true,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,MAX_ENTRIES,positionFor,entryDigest,verifyCustodySuccession};
