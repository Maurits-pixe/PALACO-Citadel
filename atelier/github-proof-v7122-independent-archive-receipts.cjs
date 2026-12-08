'use strict';
// v7.122 — pure review-only dual-independent archival receipt attestation.
// No publication, external delivery, durable replay tracking or release authority.
// Independent pins MUST be authenticated outside of the supplied archive.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyPortableCheckpointHistory}=require('./github-proof-v7121-portable-checkpoint-history.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-ARCHIVE-RECEIPT-ATTESTATION-V7122\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const GENESIS_RECEIPT_SHA256=sha(Buffer.concat([DOMAIN,Buffer.from('GENESIS')]));
function receiptPayload({receipt_id,receipt_sequence,previous_receipt_sha256,
 archive_sha256,checkpoint_head_sha256,checkpoint_count}){
 assert.match(receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid archive receipt identifier');
 assert.ok(Number.isSafeInteger(receipt_sequence)&&receipt_sequence>=1,
  'Invalid archive receipt sequence');
 assert.ok(isSha(previous_receipt_sha256),'Missing original predecessor receipt SHA-256');
 assert.ok(isSha(archive_sha256)&&isSha(checkpoint_head_sha256),
  'Invalid archive or checkpoint independent hash');
 assert.ok(Number.isSafeInteger(checkpoint_count)&&checkpoint_count>=1&&checkpoint_count<=64,
  'Invalid bounded historical checkpoint count');
 return {schema:'palaco.citadel.atelier.independent-portable-archive-receipt/1',
  receipt_id,receipt_sequence,previous_receipt_sha256,
  archive_sha256,checkpoint_head_sha256,checkpoint_count,
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'};
}
function historicalKeyPins(archive){
 const keys=new Set();
 for(const entry of archive.entries){
  const ev=entry.evidence;
  for(const witness of [...ev.previous_observers,...ev.next_observers])
   keys.add(witness.spki_sha256);
  for(const custody of Object.values(archive.custody_snapshots)){
   const original=JSON.parse(custody);
   for(const transfer of original.entries){
    const t=transfer.evidence;
    for(const signer of t.independent_custodians)keys.add(signer.spki_sha256);
    for(const raw of Object.values(t.bundle.snapshots)){
     const snapshot=JSON.parse(raw);
     for(const record of snapshot.entries){
      keys.add(record.evidence.witness.spki_sha256);
      for(const reviewer of record.evidence.genesis.reviewers)keys.add(reviewer.spki_sha256);
      for(const transition of record.evidence.transitions)
       for(const reviewer of transition.roster.reviewers)keys.add(reviewer.spki_sha256);
     }
    }
    for(const item of t.bundle.entries)
     for(const witness of item.original.decision.independent_recovery_witnesses)
      keys.add(witness.spki_sha256);
   }
  }
 }
 return keys;
}
function verifyArchiveReceipt({archive,trust,payload,attestations,archival_witnesses,
 external_witness_spki_sha256,external_receipt_sha256,external_previous_receipt_sha256,
 spent_receipt_ids,external_receipt_observations}){
 const verified=verifyPortableCheckpointHistory({archive,trust});
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.ok(payload&&Object.getPrototypeOf(payload)===Object.prototype,
  'Original archive receipt payload required');
 assert.deepEqual(payload,receiptPayload(payload),'Unexpected original archive receipt fields');
 assert.equal(payload.archive_sha256,trust.expected_archive_sha256,
  'Archival receipt does not bind independent exact archive digest');
 assert.equal(payload.checkpoint_head_sha256,verified.head_sha256,
  'Archival receipt does not bind verified checkpoint head');
 assert.equal(payload.checkpoint_count,verified.transition_count,
  'Archival receipt does not bind checkpoint count');
 assert.ok(isSha(external_previous_receipt_sha256),
  'Independently pinned predecessor receipt required');
 assert.equal(payload.previous_receipt_sha256,external_previous_receipt_sha256,
  'Independent predecessor receipt continuity mismatch');
 if(payload.receipt_sequence===1)
  assert.equal(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
   'Initial receipt predecessor must be genesis');
 else assert.notEqual(payload.previous_receipt_sha256,GENESIS_RECEIPT_SHA256,
   'Later receipt cannot reset to genesis');
 assert.ok(Array.isArray(spent_receipt_ids)&&spent_receipt_ids.length<=100000,
  'Independent bounded spent receipt registry required');
 assert.ok(spent_receipt_ids.every(x=>typeof x==='string'),'Invalid spent receipt ID');
 assert.ok(!spent_receipt_ids.includes(payload.receipt_id),'Archive receipt ID replay');
 assert.ok(Array.isArray(archival_witnesses)&&archival_witnesses.length===2,
  'Exactly two independent archival witnesses required');
 assert.ok(Array.isArray(external_witness_spki_sha256)&&external_witness_spki_sha256.length===2&&
  external_witness_spki_sha256.every(isSha)&&new Set(external_witness_spki_sha256).size===2,
  'Two independent externally pinned archival witness keys required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,
  'Two original independent archival receipt signatures required');
 const trusted=new Set(external_witness_spki_sha256),historical=historicalKeyPins(archive);
 const roster=new Map(),usedKeys=new Set();
 for(const witness of archival_witnesses){
  assert.ok(witness&&Object.getPrototypeOf(witness)===Object.prototype,
   'Invalid original archival witness identity');
  assert.match(witness.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid archival witness ID');
  assert.ok(!roster.has(witness.id),'Duplicate archival witness identity');
  assert.equal(typeof witness.public_key_pem,'string','Missing original archival witness public key');
  const key=crypto.createPublicKey(witness.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 archive witnesses allowed');
  const pin=fingerprint(key);
  assert.equal(witness.spki_sha256,pin,'Archival witness SPKI mismatch');
  assert.ok(trusted.has(pin),'Archival witness key not independently pinned');
  assert.ok(!historical.has(pin),'Archival witness key overlaps historical signed custody');
  assert.ok(!usedKeys.has(pin),'Duplicate archival witness key');
  usedKeys.add(pin);roster.set(witness.id,{key,pin});
 }
 const data=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]),usedIds=new Set();
 for(const receipt of attestations){
  const witness=roster.get(receipt?.witness_id);
  assert.ok(witness,'Untrusted original archival receipt signer');
  assert.ok(!usedIds.has(receipt.witness_id),'Repeated archival receipt signer');
  usedIds.add(receipt.witness_id);
  assert.equal(receipt.spki_sha256,witness.pin,'Archival signed receipt witness key mismatch');
  assert.match(receipt.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid archival signature encoding');
  const bytes=Buffer.from(receipt.signature,'base64url');
  assert.equal(bytes.length,64,'Noncanonical archival Ed25519 signature');
  assert.equal(bytes.toString('base64url'),receipt.signature,'Noncanonical archival signature encoding');
  assert.ok(crypto.verify(null,data,witness.key,bytes),'Invalid independent archival receipt signature');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_receipt_sha256),'Missing independently pinned original archival receipt');
 assert.equal(digest,external_receipt_sha256,'Independent original archive receipt digest mismatch');
 assert.ok(Array.isArray(external_receipt_observations)&&external_receipt_observations.length<=128,
  'Independent external archival receipt observations required');
 const observations=new Map();
 for(const obs of external_receipt_observations){
  assert.match(obs?.receipt_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid observed archive receipt ID');
  assert.ok(isSha(obs.receipt_sha256),'Invalid external archive receipt digest');
  const prior=observations.get(obs.receipt_id);
  assert.ok(!prior||prior===obs.receipt_sha256,'Independent archival observers disagree');
  observations.set(obs.receipt_id,obs.receipt_sha256);
 }
 const observed=observations.get(payload.receipt_id);
 assert.ok(!observed||observed===digest,'Conflicting independent published archive receipt');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-independent-archive-receipt/1',
  receipt_id:payload.receipt_id,receipt_sequence:payload.receipt_sequence,
  receipt_sha256:digest,previous_receipt_sha256:payload.previous_receipt_sha256,
  archive_sha256:payload.archive_sha256,checkpoint_head_sha256:verified.head_sha256,
  independent_witnesses_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_RECEIPT_SHA256,receiptPayload,verifyArchiveReceipt};
