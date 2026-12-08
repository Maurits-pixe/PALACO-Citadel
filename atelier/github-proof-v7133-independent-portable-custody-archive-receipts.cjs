'use strict';
// v7.133 — read-only dual-independent archival custody attestations.
// Out-of-band independent keys, predecessor SHA, spent IDs and publication
// observations are prerequisites. No external delivery, release or authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {verifyPortableRecoveryCustodyHistory}=require('./github-proof-v7132-portable-recovery-custody-history.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-PORTABLE-RECOVERY-CUSTODY-ARCHIVE-ATTESTATION-V7133\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_RECEIPT_SHA256=sha(Buffer.concat([DOMAIN,Buffer.from('GENESIS')]));
function receiptPayload({receipt_id,receipt_sequence,previous_receipt_sha256,
 archive_sha256,snapshot_sha256,custody_head_sha256,custody_count}){
 assert.match(receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid portable custody archive receipt ID');
 assert.ok(Number.isSafeInteger(receipt_sequence)&&receipt_sequence>=1,
  'Invalid portable custody archive receipt sequence');
 assert.ok(isSha(previous_receipt_sha256)&&isSha(archive_sha256)&&
  isSha(snapshot_sha256)&&isSha(custody_head_sha256),
  'Missing independent portable custody archive digest');
 assert.ok(Number.isSafeInteger(custody_count)&&custody_count>=1&&custody_count<=64,
  'Invalid bounded original custody receipt count');
 return {schema:'palaco.citadel.atelier.independent-portable-custody-archive-receipt/1',
  receipt_id,receipt_sequence,previous_receipt_sha256,
  archive_sha256,snapshot_sha256,custody_head_sha256,custody_count,
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',
  release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function historicalSignerPins(archive){
 const ids=new Set(),snapshot=JSON.parse(archive.custody_snapshot_bytes);
 for(const entry of snapshot.entries){
  const ev=entry.evidence;
  for(const witness of ev.independent_custody_witnesses)ids.add(witness.spki_sha256);
  for(const recoveryEntry of ev.archive.entries){
   for(const witness of recoveryEntry.evidence.independent_recovery_witnesses)
    ids.add(witness.spki_sha256);
  }
  for(const bytes of Object.values(ev.archive.receipt_snapshots)){
   const original=JSON.parse(bytes);
   for(const pin of historicalPins(original.entries))ids.add(pin);
  }
 }
 return ids;
}
function verifyPortableCustodyArchiveReceipt({archive,trust,payload,attestations,
 independent_archive_witnesses,external_archive_witness_spki_sha256,
 external_receipt_sha256,external_previous_receipt_sha256,
 independent_spent_receipt_ids,external_receipt_observations}){
 const verified=verifyPortableRecoveryCustodyHistory({archive,trust});
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.ok(payload&&Object.getPrototypeOf(payload)===Object.prototype,
  'Original portable custody archive receipt required');
 assert.deepEqual(payload,receiptPayload(payload),
  'Unexpected portable custody archive receipt fields or authority');
 assert.equal(payload.archive_sha256,verified.archive_sha256,
  'Custody receipt not bound to independently pinned original archive');
 assert.equal(payload.snapshot_sha256,verified.snapshot_sha256,
  'Custody receipt not bound to independently pinned original snapshot');
 assert.equal(payload.custody_head_sha256,verified.head_sha256,
  'Custody receipt not bound to verified original historical custody head');
 assert.equal(payload.custody_count,verified.receipt_count,
  'Custody receipt not bound to verified original historical custody count');
 assert.ok(isSha(external_previous_receipt_sha256),
  'Independent predecessor portable custody receipt SHA required');
 assert.equal(payload.previous_receipt_sha256,external_previous_receipt_sha256,
  'Original custody receipt predecessor differs from independent pin');
 if(payload.receipt_sequence===1)
  assert.equal(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
   'Initial custody archive receipt must follow genesis');
 else assert.notEqual(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
  'Later custody archive receipt cannot reset to genesis');
 assert.ok(Array.isArray(independent_spent_receipt_ids)&&
  independent_spent_receipt_ids.length<=100000&&
  independent_spent_receipt_ids.every(x=>typeof x==='string'),
  'Independent bounded custody archive spent-ID history required');
 assert.ok(!independent_spent_receipt_ids.includes(payload.receipt_id),
  'Portable custody archive receipt ID replay');
 assert.ok(Array.isArray(independent_archive_witnesses)&&
  independent_archive_witnesses.length===2,
  'Exactly two independent custody archive witnesses required');
 assert.ok(Array.isArray(external_archive_witness_spki_sha256)&&
  external_archive_witness_spki_sha256.length===2&&
  external_archive_witness_spki_sha256.every(isSha)&&
  new Set(external_archive_witness_spki_sha256).size===2,
  'Exactly two independently pinned custody archive witness keys required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,
  'Exactly two original independently signed custody archive attestations required');
 const trusted=new Set(external_archive_witness_spki_sha256),
  historic=historicalSignerPins(archive),roster=new Map(),usedKeys=new Set();
 for(const w of independent_archive_witnesses){
  assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,
   'Original independent archive witness identity required');
  assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid archival witness identity');
  assert.ok(!roster.has(w.id),'Duplicate archival witness identity');
  assert.equal(typeof w.public_key_pem,'string','Missing original archival witness public key');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 archival witnesses permitted');
  const pin=fingerprint(key);
  assert.equal(w.spki_sha256,pin,'Archive witness public key SPKI mismatch');
  assert.ok(trusted.has(pin),'Archive witness key lacks independently trusted pin');
  assert.ok(!historic.has(pin),'Archive witness overlaps original historical signer authority');
  assert.ok(!usedKeys.has(pin),'Duplicate archive witness public key');
  usedKeys.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]),usedIds=new Set();
 for(const a of attestations){
  const witness=roster.get(a?.witness_id);
  assert.ok(witness,'Untrusted original custody archive signer');
  assert.ok(!usedIds.has(a.witness_id),'Repeated original custody archive signer');
  usedIds.add(a.witness_id);
  assert.equal(a.spki_sha256,witness.pin,'Signed archive witness SPKI mismatch');
  assert.match(a.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid archive Ed25519 signature encoding');
  const signature=Buffer.from(a.signature,'base64url');
  assert.equal(signature.length,64,'Noncanonical archive Ed25519 signature length');
  assert.equal(signature.toString('base64url'),a.signature,
   'Noncanonical archive Ed25519 signature bytes');
  assert.ok(crypto.verify(null,data,witness.key,signature),
   'Invalid independently signed portable custody archive receipt');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_receipt_sha256),
  'Missing independently pinned original portable custody receipt SHA');
 assert.equal(digest,external_receipt_sha256,
  'Original signed custody archive receipt differs from independent SHA');
 assert.ok(Array.isArray(external_receipt_observations)&&
  external_receipt_observations.length<=128,
  'Independent bounded original custody archive observations required');
 const observations=new Map();
 for(const obs of external_receipt_observations){
  assert.match(obs?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,
   'Invalid witnessed custody archive receipt ID');
  assert.ok(isSha(obs.receipt_sha256),'Invalid witnessed custody archive receipt SHA');
  const prior=observations.get(obs.receipt_id);
  assert.ok(!prior||prior===obs.receipt_sha256,
   'Independent custody archive observers report split view');
  observations.set(obs.receipt_id,obs.receipt_sha256);
 }
 const observed=observations.get(payload.receipt_id);
 assert.ok(!observed||observed===digest,
  'Conflicting independent custody archive receipt publication');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-custody-archive-receipt/1',
  receipt_id:payload.receipt_id,receipt_sequence:payload.receipt_sequence,
  receipt_sha256:digest,previous_receipt_sha256:payload.previous_receipt_sha256,
  archive_sha256:verified.archive_sha256,snapshot_sha256:verified.snapshot_sha256,
  custody_head_sha256:verified.head_sha256,custody_count:verified.receipt_count,
  independent_witnesses_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_RECEIPT_SHA256,receiptPayload,verifyPortableCustodyArchiveReceipt};
