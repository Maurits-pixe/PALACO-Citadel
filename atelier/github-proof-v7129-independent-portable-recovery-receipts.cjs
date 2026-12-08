'use strict';
// v7.129 — read-only dual-independent portable recovery archive receipts.
// All external pins, witness identities, replay lists and observations are
// independent inputs, not evidence that an external handoff occurred.
// No key issuance, networking, publication, storage writer or GO authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {verifyPortableRecoveryHistory}=require('./github-proof-v7128-portable-recovery-history.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-PORTABLE-RECOVERY-CUSTODY-RECEIPT-V7129\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_RECEIPT_SHA256=sha(Buffer.concat([DOMAIN,Buffer.from('GENESIS')]));
function receiptPayload({receipt_id,receipt_sequence,previous_receipt_sha256,
 archive_sha256,recovery_head_sha256,recovery_count}){
 assert.match(receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid independent recovery archive receipt ID');
 assert.ok(Number.isSafeInteger(receipt_sequence)&&receipt_sequence>=1,
  'Invalid signed recovery archive receipt sequence');
 assert.ok(isSha(previous_receipt_sha256)&&isSha(archive_sha256)&&isSha(recovery_head_sha256),
  'Missing independent recovery receipt SHA-256 reference');
 assert.ok(Number.isSafeInteger(recovery_count)&&recovery_count>=1&&recovery_count<=64,
  'Invalid bounded historical recovery count');
 return {schema:'palaco.citadel.atelier.portable-recovery-archive-custody-receipt/1',
  receipt_id,receipt_sequence,previous_receipt_sha256,
  archive_sha256,recovery_head_sha256,recovery_count,
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',
  release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function historicSignerPins(archive){
 const ids=new Set();
 for(const entry of archive.entries){
  for(const witness of entry.evidence.independent_recovery_witnesses)
   ids.add(witness.spki_sha256);
 }
 for(const raw of Object.values(archive.receipt_snapshots)){
  const s=JSON.parse(raw);
  for(const pin of historicalPins(s.entries))ids.add(pin);
 }
 return ids;
}
function verifyRecoveryCustodyReceipt({archive,trust,payload,attestations,
 independent_custody_witnesses,external_custody_witness_spki_sha256,
 external_receipt_sha256,external_previous_receipt_sha256,
 independent_spent_receipt_ids,external_receipt_observations}){
 const verified=verifyPortableRecoveryHistory({archive,trust});
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.ok(payload&&Object.getPrototypeOf(payload)===Object.prototype,
  'Original recovery archive receipt payload required');
 assert.deepEqual(payload,receiptPayload(payload),
  'Unexpected recovery archive receipt authority or fields');
 assert.equal(payload.archive_sha256,trust.expected_archive_sha256,
  'Recovery custody receipt not bound to independently pinned original archive');
 assert.equal(payload.recovery_head_sha256,verified.head_sha256,
  'Recovery custody receipt not bound to verified historical head');
 assert.equal(payload.recovery_count,verified.recovery_count,
  'Recovery custody receipt not bound to historical recovery count');
 assert.ok(isSha(external_previous_receipt_sha256),
  'Independent predecessor recovery custody receipt SHA required');
 assert.equal(payload.previous_receipt_sha256,external_previous_receipt_sha256,
  'Recovery custody predecessor differs from independently pinned original');
 if(payload.receipt_sequence===1)
  assert.equal(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
   'Initial recovery custody receipt must follow domain-separated genesis');
 else assert.notEqual(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
  'Recovery custody receipt cannot reset to genesis');
 assert.ok(Array.isArray(independent_spent_receipt_ids)&&independent_spent_receipt_ids.length<=100000&&
  independent_spent_receipt_ids.every(x=>typeof x==='string'),
  'Independent spent recovery custody receipt registry required');
 assert.ok(!independent_spent_receipt_ids.includes(payload.receipt_id),
  'Recovery custody receipt identifier replay');
 assert.ok(Array.isArray(independent_custody_witnesses)&&
  independent_custody_witnesses.length===2,'Exactly two independent custody witnesses required');
 assert.ok(Array.isArray(external_custody_witness_spki_sha256)&&
  external_custody_witness_spki_sha256.length===2&&
  external_custody_witness_spki_sha256.every(isSha)&&
  new Set(external_custody_witness_spki_sha256).size===2,
  'Two distinct independently pinned custody witnesses required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,
  'Exactly two original signed recovery custody attestations required');
 const trusted=new Set(external_custody_witness_spki_sha256);
 const historical=historicSignerPins(archive),roster=new Map(),usedKeys=new Set();
 for(const w of independent_custody_witnesses){
  assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,
   'Original independent custody witness identity required');
  assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid independent custody witness ID');
  assert.ok(!roster.has(w.id),'Repeated independent custody witness ID');
  assert.equal(typeof w.public_key_pem,'string','Missing custody witness original public key');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 custody witness keys permitted');
  const pin=fingerprint(key);
  assert.equal(w.spki_sha256,pin,'Custody witness original SPKI mismatch');
  assert.ok(trusted.has(pin),'Custody witness public key lacks independent pin');
  assert.ok(!historical.has(pin),'Custody witness overlaps historical signature authority');
  assert.ok(!usedKeys.has(pin),'Duplicate custody witness public key');
  roster.set(w.id,{key,pin});usedKeys.add(pin);
 }
 const message=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]),usedIds=new Set();
 for(const a of attestations){
  const signer=roster.get(a?.witness_id);
  assert.ok(signer,'Untrusted original recovery custody signer');
  assert.ok(!usedIds.has(a.witness_id),'Repeated original recovery custody signer');
  usedIds.add(a.witness_id);
  assert.equal(a.spki_sha256,signer.pin,'Signed custody witness key pin mismatch');
  assert.match(a.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid custody Ed25519 signature encoding');
  const bytes=Buffer.from(a.signature,'base64url');
  assert.equal(bytes.length,64,'Noncanonical custody signature byte length');
  assert.equal(bytes.toString('base64url'),a.signature,'Noncanonical custody signature encoding');
  assert.ok(crypto.verify(null,message,signer.key,bytes),'Invalid independent recovery custody signature');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_receipt_sha256),'Independent original recovery custody receipt digest required');
 assert.equal(external_receipt_sha256,digest,
  'Recovery custody receipt disagrees with independently pinned original SHA');
 assert.ok(Array.isArray(external_receipt_observations)&&
  external_receipt_observations.length<=128,
  'Bounded independent recovery custody receipt observations required');
 const observed=new Map();
 for(const o of external_receipt_observations){
  assert.match(o?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid witnessed recovery custody receipt ID');
  assert.ok(isSha(o.receipt_sha256),'Invalid observed recovery custody receipt SHA');
  const prior=observed.get(o.receipt_id);
  assert.ok(!prior||prior===o.receipt_sha256,
   'Independent recovery custody observers report split view');
  observed.set(o.receipt_id,o.receipt_sha256);
 }
 const other=observed.get(payload.receipt_id);
 assert.ok(!other||other===digest,'Conflicting independent recovery custody publication');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-recovery-custody-receipt/1',
  receipt_id:payload.receipt_id,receipt_sequence:payload.receipt_sequence,
  receipt_sha256:digest,previous_receipt_sha256:payload.previous_receipt_sha256,
  archive_sha256:payload.archive_sha256,
  recovery_head_sha256:verified.head_sha256,recovery_count:verified.recovery_count,
  independent_witnesses_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_RECEIPT_SHA256,receiptPayload,verifyRecoveryCustodyReceipt};
