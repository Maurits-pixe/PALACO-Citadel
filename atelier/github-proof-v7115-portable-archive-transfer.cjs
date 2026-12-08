'use strict';
// v7.115 — two-custodian signed offline archive transfer verification.
// No network, archive publication, key provisioning or release authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyPortableHistory}=require('./github-proof-v7114-portable-recovery-evidence.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-PORTABLE-ARCHIVE-TRANSFER-V7115\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function manifestFor(bundle,trust){
 assert.ok(bundle&&Object.getPrototypeOf(bundle)===Object.prototype,'Plain archive required');
 assert.ok(trust&&trust.pins,'Independent historical pins required');
 const archiveBytes=JSON.stringify(bundle);
 assert.ok(Buffer.byteLength(archiveBytes)<=8*1024*1024,'Archive exceeds transfer size bound');
 const entries=bundle.entries;
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=64,'Bounded original archive records required');
 const snapshots=bundle.snapshots;
 assert.ok(snapshots&&Object.getPrototypeOf(snapshots)===Object.prototype,'Original snapshots required');
 const snapshotKeys=Object.keys(snapshots).sort();
 assert.ok(snapshotKeys.length>=1&&snapshotKeys.length<=64,'Bounded original snapshots required');
 const snapshotManifest=snapshotKeys.map(key=>{
  assert.ok(isSha(key),'Invalid original snapshot SHA-256 key');
  const bytes=snapshots[key];
  assert.equal(typeof bytes,'string','Exact original snapshot bytes required');
  assert.equal(sha(bytes),key,'Original snapshot SHA-256 mismatch');
  return {sha256:key,size_bytes:Buffer.byteLength(bytes)};
 });
 const itemManifest=entries.map(({original,lock_present},i)=>{
  assert.ok(original&&Object.getPrototypeOf(original)===Object.prototype,'Original historical record missing');
  assert.equal(typeof lock_present,'boolean','Missing historical signed lock status');
  assert.equal(original.sequence,i+1,'Nonsequential original archive');
  return {sequence:original.sequence,original_sha256:sha(canonical(original)),lock_present};
 });
 return {schema:'palaco.citadel.atelier.portable-archive-manifest/1',
  archive_sha256:sha(archiveBytes),archive_size_bytes:Buffer.byteLength(archiveBytes),
  record_count:entries.length,snapshot_count:snapshotKeys.length,
  history_head_sha256:trust.pins.head_sha256,
  history_floor_sequence:trust.pins.floor_sequence,
  history_floor_sha256:trust.pins.floor_sha256,
  entries:itemManifest,snapshots:snapshotManifest,
  purpose:'REVIEW_ONLY',authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function transferPayload({transfer_id,manifest}){
 assert.match(transfer_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid archive transfer ID');
 assert.ok(manifest&&manifest.schema==='palaco.citadel.atelier.portable-archive-manifest/1',
  'Original archive manifest required');
 return {schema:'palaco.citadel.atelier.dual-custodian-archive-transfer/1',
  transfer_id,manifest_sha256:sha(canonical(manifest)),
  archive_sha256:manifest.archive_sha256,
  history_head_sha256:manifest.history_head_sha256,
  history_floor_sequence:manifest.history_floor_sequence,
  history_floor_sha256:manifest.history_floor_sha256,
  purpose:'REVIEW_ONLY',authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function verifyTransfer({bundle,trust,manifest,transfer,receipts,independent_custodians,
 trusted_custodian_spki_sha256,spent_transfer_ids,external_transfer_observations}){
 const verified=verifyPortableHistory({bundle,trust});
 assert.ok(verified.portable_review_only_verified&&verified.authorization==='DENY');
 assert.ok(manifest&&Object.getPrototypeOf(manifest)===Object.prototype,'Original manifest required');
 assert.deepEqual(manifest,manifestFor(bundle,trust),'Archive manifest does not match exact original archive');
 assert.ok(transfer&&Object.getPrototypeOf(transfer)===Object.prototype,'Original transfer payload required');
 assert.deepEqual(transfer,transferPayload({transfer_id:transfer.transfer_id,manifest}),
  'Transfer payload does not bind exact archive manifest');
 assert.ok(Array.isArray(spent_transfer_ids)&&spent_transfer_ids.length<=100000,
  'Independent spent transfer ID registry required');
 assert.ok(spent_transfer_ids.every(x=>typeof x==='string'),'Invalid spent transfer registry');
 assert.ok(!spent_transfer_ids.includes(transfer.transfer_id),'Transfer ID already spent');
 assert.ok(Array.isArray(external_transfer_observations)&&external_transfer_observations.length<=128,
  'Independent transfer observations required');
 const digest=sha(canonical(transfer));
 for(const observation of external_transfer_observations){
  assert.match(observation?.transfer_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid observed transfer ID');
  assert.ok(isSha(observation.transfer_sha256),'Invalid external transfer observation');
  if(observation.transfer_id===transfer.transfer_id)
   assert.equal(observation.transfer_sha256,digest,'Conflicting independent transfer observation');
 }
 assert.ok(Array.isArray(independent_custodians)&&independent_custodians.length>=2&&independent_custodians.length<=64,
  'Independent external custodian identity roster required');
 assert.ok(Array.isArray(trusted_custodian_spki_sha256)&&trusted_custodian_spki_sha256.length>=2&&
  trusted_custodian_spki_sha256.length<=64&&trusted_custodian_spki_sha256.every(isSha),
  'Independently pinned custodian public keys required');
 assert.equal(new Set(trusted_custodian_spki_sha256).size,trusted_custodian_spki_sha256.length,
  'Duplicate external custodian pins');
 assert.ok(Array.isArray(receipts)&&receipts.length===2,'Exactly two signed independent transfer receipts required');
 const historical=new Set();
 for(const snapshotBytes of Object.values(bundle.snapshots)){
  const snapshot=JSON.parse(snapshotBytes);
  for(const entry of snapshot.entries){
   for(const reviewer of entry.evidence.genesis.reviewers)historical.add(reviewer.spki_sha256);
   for(const transition of entry.evidence.transitions)
    for(const reviewer of transition.roster.reviewers)historical.add(reviewer.spki_sha256);
   historical.add(entry.evidence.witness.spki_sha256);
  }
 }
 for(const item of bundle.entries){
  for(const witness of item.original.decision.independent_recovery_witnesses)
   historical.add(witness.spki_sha256);
 }
 const roster=new Map(),pins=new Set();
 for(const custodian of independent_custodians){
  assert.ok(custodian&&Object.getPrototypeOf(custodian)===Object.prototype,'Invalid archive custodian record');
  assert.match(custodian.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid archive custodian identity');
  assert.ok(!roster.has(custodian.id),'Duplicate archive custodian ID');
  assert.equal(typeof custodian.public_key_pem,'string','Missing archive custodian public key');
  const key=crypto.createPublicKey(custodian.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 archive custodians allowed');
  const pin=fingerprint(key);
  assert.equal(pin,custodian.spki_sha256,'Archive custodian SPKI mismatch');
  assert.ok(trusted_custodian_spki_sha256.includes(pin),'Archive custodian lacks independent external key pin');
  assert.ok(!pins.has(pin),'Duplicate archive custodian key');
  assert.ok(!historical.has(pin),'Archive custodian overlaps historical reviewer or witness');
  roster.set(custodian.id,{key,pin});pins.add(pin);
 }
 const bytes=Buffer.concat([DOMAIN,Buffer.from(canonical(transfer))]);
 const signedIds=new Set(),signedPins=new Set();
 for(const receipt of receipts){
  assert.ok(receipt&&Object.getPrototypeOf(receipt)===Object.prototype,'Invalid signed archive receipt');
  const custodian=roster.get(receipt.custodian_id);
  assert.ok(custodian,'Untrusted archive receipt custodian');
  assert.ok(!signedIds.has(receipt.custodian_id),'Repeated archive receipt custodian ID');
  assert.ok(!signedPins.has(custodian.pin),'Repeated archive receipt signing key');
  signedIds.add(receipt.custodian_id);signedPins.add(custodian.pin);
  assert.equal(receipt.spki_sha256,custodian.pin,'Archive receipt signer key mismatch');
  assert.match(receipt.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid archive receipt signature encoding');
  const sig=Buffer.from(receipt.signature,'base64url');
  assert.equal(sig.length,64,'Noncanonical archive receipt signature length');
  assert.equal(sig.toString('base64url'),receipt.signature,'Noncanonical archive receipt signature encoding');
  assert.ok(crypto.verify(null,bytes,custodian.key,sig),'Invalid independent archive receipt signature');
 }
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-archive-transfer/1',
  transfer_id:transfer.transfer_id,transfer_sha256:digest,
  manifest_sha256:transfer.manifest_sha256,archive_sha256:manifest.archive_sha256,
  history_head_sha256:verified.head_sha256,record_count:verified.record_count,
  custodian_ids:Object.freeze([...signedIds].sort()),
  independent_signatures_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,manifestFor,transferPayload,verifyTransfer};
