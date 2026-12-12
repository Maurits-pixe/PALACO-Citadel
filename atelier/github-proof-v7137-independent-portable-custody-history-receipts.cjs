'use strict';
// v7.137 — read-only dual-independent Ed25519 witness attestations for
// v7.136 portable custody receipt history. Out-of-band trust roots are
// mandatory; no remote publication, release, or private-key operation.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {verifyPortableCustodyArchiveHistory}=require('./github-proof-v7136-portable-custody-archive-history.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-PORTABLE-CUSTODY-HISTORY-RECEIPT-V7137\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_RECEIPT_SHA256=sha(Buffer.concat([DOMAIN,Buffer.from('GENESIS')]));
function receiptPayload({receipt_id,receipt_sequence,previous_receipt_sha256,
 archive_sha256,snapshot_sha256,history_head_sha256,history_floor_sha256,
 history_floor_sequence,receipt_count}){
 assert.match(receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid portable custody history receipt ID');
 assert.ok(Number.isSafeInteger(receipt_sequence)&&receipt_sequence>=1,
  'Invalid portable custody history receipt sequence');
 for(const x of [previous_receipt_sha256,archive_sha256,snapshot_sha256,
  history_head_sha256,history_floor_sha256])
  assert.ok(isSha(x),'Missing original custody history SHA-256 reference');
 assert.ok(Number.isSafeInteger(history_floor_sequence)&&history_floor_sequence>=1,
  'Invalid original custody history floor sequence');
 assert.ok(Number.isSafeInteger(receipt_count)&&receipt_count>=1&&receipt_count<=64,
  'Invalid bounded original custody history receipt count');
 return {schema:'palaco.citadel.atelier.independent-portable-custody-history-receipt/1',
  receipt_id,receipt_sequence,previous_receipt_sha256,
  archive_sha256,snapshot_sha256,history_head_sha256,history_floor_sha256,
  history_floor_sequence,receipt_count,
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'};
}
function historicSignerPins(archive){
 const ids=new Set(),snapshot=JSON.parse(archive.snapshot_bytes);
 for(const entry of snapshot.entries){
  const ev=entry.evidence;
  for(const w of ev.independent_archive_witnesses)ids.add(w.spki_sha256);
  const oldCustody=JSON.parse(ev.archive.custody_snapshot_bytes);
  for(const oldEntry of oldCustody.entries){
   for(const w of oldEntry.evidence.independent_custody_witnesses)ids.add(w.spki_sha256);
   for(const recoveryEntry of oldEntry.evidence.archive.entries)
    for(const w of recoveryEntry.evidence.independent_recovery_witnesses)
     ids.add(w.spki_sha256);
   for(const raw of Object.values(oldEntry.evidence.archive.receipt_snapshots)){
    const original=JSON.parse(raw);
    for(const pin of historicalPins(original.entries))ids.add(pin);
   }
  }
 }
 return ids;
}
function verifyPortableCustodyHistoryReceipt({archive,trust,payload,attestations,
 independent_history_witnesses,external_history_witness_spki_sha256,
 external_receipt_sha256,external_previous_receipt_sha256,
 independent_spent_receipt_ids,external_receipt_observations}){
 const verified=verifyPortableCustodyArchiveHistory({archive,trust});
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.ok(payload&&Object.getPrototypeOf(payload)===Object.prototype,
  'Original portable custody history receipt payload required');
 assert.deepEqual(payload,receiptPayload(payload),
  'Unexpected portable custody history receipt fields or authority');
 assert.equal(payload.archive_sha256,verified.archive_sha256,
  'Custody history receipt not bound to independently verified archive SHA');
 assert.equal(payload.snapshot_sha256,verified.snapshot_sha256,
  'Custody history receipt not bound to independently verified snapshot SHA');
 assert.equal(payload.history_head_sha256,verified.head_sha256,
  'Custody history receipt not bound to verified original history head');
 assert.equal(payload.history_floor_sha256,verified.floor_sha256,
  'Custody history receipt not bound to verified original history floor');
 assert.equal(payload.history_floor_sequence,verified.floor_sequence,
  'Custody history receipt not bound to verified original floor sequence');
 assert.equal(payload.receipt_count,verified.receipt_count,
  'Custody history receipt not bound to verified original receipt count');
 assert.ok(isSha(external_previous_receipt_sha256),
  'Independent predecessor portable custody history receipt SHA required');
 assert.equal(payload.previous_receipt_sha256,external_previous_receipt_sha256,
  'Original custody history receipt predecessor differs from external pin');
 if(payload.receipt_sequence===1)
  assert.equal(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
   'Initial custody history receipt must follow domain-separated genesis');
 else assert.notEqual(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
  'Later custody history receipt cannot reset to genesis');
 assert.ok(Array.isArray(independent_spent_receipt_ids)&&
  independent_spent_receipt_ids.length<=100000&&
  independent_spent_receipt_ids.every(x=>typeof x==='string'),
  'Independent bounded custody history spent-ID registry required');
 assert.ok(!independent_spent_receipt_ids.includes(payload.receipt_id),
  'Portable custody history receipt ID replay');
 assert.ok(Array.isArray(independent_history_witnesses)&&
  independent_history_witnesses.length===2,
  'Exactly two independent custody history witnesses required');
 assert.ok(Array.isArray(external_history_witness_spki_sha256)&&
  external_history_witness_spki_sha256.length===2&&
  external_history_witness_spki_sha256.every(isSha)&&
  new Set(external_history_witness_spki_sha256).size===2,
  'Exactly two distinct externally pinned history witness keys required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,
  'Exactly two original independently signed custody history attestations required');
 const trusted=new Set(external_history_witness_spki_sha256),
  old=historicSignerPins(archive),roster=new Map(),used=new Set();
 for(const w of independent_history_witnesses){
  assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,
   'Original independent custody history witness required');
  assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid original history witness identity');
  assert.ok(!roster.has(w.id),'Duplicate original history witness identity');
  assert.equal(typeof w.public_key_pem,'string','Missing original history witness public key');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 history witnesses permitted');
  const pin=fingerprint(key);
  assert.equal(w.spki_sha256,pin,'History witness SPKI mismatch');
  assert.ok(trusted.has(pin),'History witness lacks independent SPKI trust anchor');
  assert.ok(!old.has(pin),'History witness overlaps original historical signer authority');
  assert.ok(!used.has(pin),'Repeated independent history witness public key');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]),seen=new Set();
 for(const a of attestations){
  const witness=roster.get(a?.witness_id);
  assert.ok(witness,'Untrusted original custody history witness attestation');
  assert.ok(!seen.has(a.witness_id),'Repeated original custody history witness signature');
  seen.add(a.witness_id);
  assert.equal(a.spki_sha256,witness.pin,'Signed original history witness SPKI mismatch');
  assert.match(a.signature||'',/^[A-Za-z0-9_-]{86}$/,
   'Invalid original history witness signature encoding');
  const signature=Buffer.from(a.signature,'base64url');
  assert.equal(signature.length,64,'Noncanonical history witness signature length');
  assert.equal(signature.toString('base64url'),a.signature,
   'Noncanonical history witness signature bytes');
  assert.ok(crypto.verify(null,data,witness.key,signature),
   'Invalid independently signed portable custody history receipt');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_receipt_sha256),
  'Missing independent original custody history receipt SHA anchor');
 assert.equal(digest,external_receipt_sha256,
  'Original signed custody history receipt differs from independent SHA');
 assert.ok(Array.isArray(external_receipt_observations)&&
  external_receipt_observations.length<=128,
  'Bounded independent original custody history observations required');
 const observations=new Map();
 for(const o of external_receipt_observations){
  assert.match(o?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,
   'Invalid independently observed history receipt ID');
  assert.ok(isSha(o.receipt_sha256),'Invalid observed original custody history receipt digest');
  const previous=observations.get(o.receipt_id);
  assert.ok(!previous||previous===o.receipt_sha256,
   'Independent custody history observers report split view');
  observations.set(o.receipt_id,o.receipt_sha256);
 }
 const observed=observations.get(payload.receipt_id);
 assert.ok(!observed||observed===digest,
  'Conflicting independent custody history receipt publication');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-custody-history-receipt/1',
  receipt_id:payload.receipt_id,receipt_sequence:payload.receipt_sequence,
  receipt_sha256:digest,previous_receipt_sha256:payload.previous_receipt_sha256,
  archive_sha256:verified.archive_sha256,snapshot_sha256:verified.snapshot_sha256,
  history_head_sha256:verified.head_sha256,history_floor_sha256:verified.floor_sha256,
  history_floor_sequence:verified.floor_sequence,receipt_count:verified.receipt_count,
  independent_witnesses_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_RECEIPT_SHA256,receiptPayload,verifyPortableCustodyHistoryReceipt};
