'use strict';
// v7.116 — bounded read-only historical transfer custody chain.
// Externally authenticated trust pins and head/floor are REQUIRED.
// This does not persist, publish, activate, issue or release anything.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyTransfer}=require('./github-proof-v7115-portable-archive-transfer.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-TRANSFER-CUSTODY-LEDGER-V7116\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
function entryDigest(entry){
 assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Plain transfer ledger entry required');
 assert.deepEqual(Object.keys(entry).sort(),['evidence','previous_sha256','sequence'],
  'Unexpected historical transfer ledger fields');
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1,'Invalid transfer ledger sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid transfer predecessor digest');
 assert.ok(entry.evidence&&Object.getPrototypeOf(entry.evidence)===Object.prototype,
  'Original transfer evidence required');
 return sha(DOMAIN+canonical(entry));
}
function custodyProof(evidence){
 assert.ok(evidence&&Object.getPrototypeOf(evidence)===Object.prototype,
  'Original transfer proof required');
 assert.deepEqual(Object.keys(evidence).sort(),[
  'bundle','trust','manifest','transfer','receipts','independent_custodians',
  'trusted_custodian_spki_sha256'].sort(),'Unexpected original archive transfer proof fields');
 return sha(canonical({manifest:evidence.manifest,transfer:evidence.transfer,
  receipts:evidence.receipts,independent_custodians:evidence.independent_custodians,
  trusted_custodian_spki_sha256:evidence.trusted_custodian_spki_sha256}));
}
function verifyTransferHistory({entries,pins,external_transfer_proof_pins,
 independent_custodian_rosters,external_transfer_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,
  'Bounded nonempty transfer custody history required');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independently pinned transfer custody anchors required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent transfer genesis mismatch');
 assert.ok(isSha(pins.head_sha256),'Missing independent latest transfer custody head');
 assert.ok(Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Invalid independent anti-rollback floor sequence');
 assert.ok(isSha(pins.floor_sha256),'Missing independent anti-rollback floor digest');
 assert.ok(external_transfer_proof_pins&&Object.getPrototypeOf(external_transfer_proof_pins)===Object.prototype,
  'Independent original transfer proof pins required');
 assert.ok(independent_custodian_rosters&&Object.getPrototypeOf(independent_custodian_rosters)===Object.prototype,
  'Independent historical custodian roster pins required');
 assert.ok(Array.isArray(external_transfer_observations)&&external_transfer_observations.length<=128,
  'Independent transfer conflict observations required');
 const observations=new Map();
 for(const o of external_transfer_observations){
  assert.match(o?.transfer_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid observed transfer ID');
  assert.ok(isSha(o.transfer_sha256),'Invalid independent observed transfer SHA');
  const prior=observations.get(o.transfer_id);
  assert.ok(!prior||prior===o.transfer_sha256,
   'Independent sources disagree on transfer receipt');
  observations.set(o.transfer_id,o.transfer_sha256);
 }
 let previous=GENESIS_SHA256,floorSeen=false;
 const spent=new Set(),perArchive=new Map(),reports=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Missing historical transfer entry');
  assert.equal(entry.sequence,i+1,'Historical transfer gap, duplicate or reorder');
  assert.equal(entry.previous_sha256,previous,'Historical transfer predecessor digest mismatch');
  const evidence=entry.evidence;
  const proof= custodyProof(evidence);
  const id=evidence.transfer?.transfer_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid original transfer ID');
  assert.ok(!spent.has(id),'Historical transfer ID replay');
  assert.ok(Object.hasOwn(external_transfer_proof_pins,id),'Missing independent original transfer proof');
  assert.ok(isSha(external_transfer_proof_pins[id]),'Invalid original external proof pin');
  assert.equal(proof,external_transfer_proof_pins[id],
   'Historical transfer proof differs from independently pinned original');
  assert.ok(Object.hasOwn(independent_custodian_rosters,id),
   'Missing independently pinned original custodian roster');
  assert.deepEqual(evidence.trusted_custodian_spki_sha256,independent_custodian_rosters[id],
   'Historical custodian roster differs from external original');
  const result=verifyTransfer({...evidence,spent_transfer_ids:[...spent],
   external_transfer_observations:external_transfer_observations.filter(o=>o.transfer_id===id)});
  assert.equal(result.authorization,'DENY');
  assert.equal(result.release_approved,false);
  const observed=observations.get(id);
  assert.ok(!observed||observed===result.transfer_sha256,
   'Conflicting independently witnessed archive transfer');
  const previousTransfer=perArchive.get(result.archive_sha256);
  if(previousTransfer){
   assert.equal(previousTransfer.manifest_sha256,result.manifest_sha256,
    'Archive has conflicting original manifests');
   assert.equal(previousTransfer.history_head_sha256,result.history_head_sha256,
    'Archive has conflicting original history heads');
  }
  perArchive.set(result.archive_sha256,{manifest_sha256:result.manifest_sha256,
   history_head_sha256:result.history_head_sha256});
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent transfer rollback floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,transfer_id:id,
   transfer_sha256:result.transfer_sha256,archive_sha256:result.archive_sha256,
   entry_sha256:digest,independent_signatures_verified:result.independent_signatures_verified}));
  previous=digest;spent.add(id);
 }
 assert.equal(previous,pins.head_sha256,'Independent latest transfer custody head mismatch');
 assert.ok(floorSeen,'Historical transfer chain below independent rollback floor');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-transfer-custody-history/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  transfer_count:reports.length,transfers:Object.freeze(reports),
  review_only_verified:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,entryDigest,custodyProof,verifyTransferHistory};
