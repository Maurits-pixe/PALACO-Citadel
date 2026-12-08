'use strict';
// v7.128 — pure, offline historical recovery attestation verifier.
// Historical local paths are signed opaque provenance ONLY: not opened.
// Lock state is historical signed testimony, never a current live-lock claim.
// Requires independently authenticated archive, source and witness trust pins.
// No filesystem/network I/O, no recovery action, no authority or release.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {verifyArchiveReceiptHistory}=require('./github-proof-v7123-independent-archive-receipt-ledger.cjs');
const {DOMAIN:WITNESS_DOMAIN,payloadFor,historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {GENESIS_SHA256,entryDigest}=require('./github-proof-v7126-recovery-witness-history.cjs');
const SCHEMA='palaco.citadel.atelier.portable-recovery-witness-history/1';
const SNAPSHOT_SCHEMA='palaco.citadel.atelier.stored-archive-receipt-history/1';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const EVIDENCE_FIELDS=['directory','pins','external_original_receipt_pins',
 'independent_archival_witness_rosters','external_receipt_observations',
 'expected_snapshot_sha256','recovery_id','decision','attestations',
 'independent_recovery_witnesses','trusted_recovery_witness_spki_sha256',
 'external_decision_sha256'].sort();
function decodeOriginal(bytes,expected){
 assert.equal(typeof bytes,'string','Exact original receipt snapshot bytes required');
 assert.ok(Buffer.byteLength(bytes)>0&&Buffer.byteLength(bytes)<=8*1024*1024,
  'Empty or oversized original receipt snapshot');
 assert.ok(isSha(expected)&&sha(bytes)===expected,'Original receipt snapshot SHA mismatch');
 const snapshot=JSON.parse(bytes);
 assert.ok(snapshot&&Object.getPrototypeOf(snapshot)===Object.prototype,
  'Plain original receipt snapshot required');
 assert.deepEqual(Object.keys(snapshot).sort(),['entries','schema'],
  'Unexpected original receipt snapshot fields');
 assert.equal(snapshot.schema,SNAPSHOT_SCHEMA,'Unexpected original receipt snapshot schema');
 assert.equal(JSON.stringify(snapshot),bytes,'Original receipt snapshot bytes noncanonical');
 assert.ok(Array.isArray(snapshot.entries),'Original receipt snapshot entries missing');
 return snapshot;
}
function verifyWitnesses(evidence,historical){
 const witnessPins=evidence.trusted_recovery_witness_spki_sha256;
 assert.ok(Array.isArray(witnessPins)&&witnessPins.length===2&&
  witnessPins.every(isSha)&&new Set(witnessPins).size===2,
  'Two independent originally trusted recovery witness keys required');
 assert.ok(Array.isArray(evidence.independent_recovery_witnesses)&&
  evidence.independent_recovery_witnesses.length===2,
  'Two original independent recovery witnesses required');
 assert.ok(Array.isArray(evidence.attestations)&&evidence.attestations.length===2,
  'Two original recovery signatures required');
 const trusted=new Set(witnessPins),roster=new Map(),used=new Set();
 for(const w of evidence.independent_recovery_witnesses){
  assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,'Plain original recovery witness required');
  assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid recovery witness ID');
  assert.ok(!roster.has(w.id),'Repeated recovery witness identity');
  assert.equal(typeof w.public_key_pem,'string','Recovery witness public key missing');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 recovery witnesses allowed');
  const pin=fingerprint(key);
  assert.equal(pin,w.spki_sha256,'Recovery witness key pin mismatch');
  assert.ok(trusted.has(pin),'Recovery witness key is not independently trusted');
  assert.ok(!historical.has(pin),'Recovery witness overlaps historical receipt/custody authority');
  assert.ok(!used.has(pin),'Duplicate recovery witness SPKI pin');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([WITNESS_DOMAIN,Buffer.from(canonical(evidence.decision))]),seen=new Set();
 for(const receipt of evidence.attestations){
  const signer=roster.get(receipt?.witness_id);
  assert.ok(signer,'Untrusted original recovery signature');
  assert.ok(!seen.has(receipt.witness_id),'Repeated original recovery signer');
  seen.add(receipt.witness_id);
  assert.equal(receipt.spki_sha256,signer.pin,'Signed recovery witness pin mismatch');
  assert.match(receipt.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid original recovery signature encoding');
  const sig=Buffer.from(receipt.signature,'base64url');
  assert.equal(sig.length,64,'Noncanonical recovery signature length');
  assert.equal(sig.toString('base64url'),receipt.signature,'Noncanonical recovery signature bytes');
  assert.ok(crypto.verify(null,data,signer.key,sig),
   'Invalid original independently signed recovery attestation');
 }
 return sha(canonical({decision:evidence.decision,attestations:evidence.attestations}));
}
function verifyPortableRecoveryHistory({archive,trust}){
 assert.ok(archive&&Object.getPrototypeOf(archive)===Object.prototype,
  'Plain portable recovery history archive required');
 assert.deepEqual(Object.keys(archive).sort(),['entries','receipt_snapshots','schema'],
  'Unexpected portable recovery history archive fields');
 assert.equal(archive.schema,SCHEMA,'Wrong portable recovery archive schema');
 assert.ok(Array.isArray(archive.entries)&&archive.entries.length>=1&&
  archive.entries.length<=64,'Bounded nonempty portable recovery history required');
 assert.ok(archive.receipt_snapshots&&
  Object.getPrototypeOf(archive.receipt_snapshots)===Object.prototype&&
  Object.keys(archive.receipt_snapshots).length>=1&&
  Object.keys(archive.receipt_snapshots).length<=64,
  'Bounded source receipt snapshots required');
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,
  'Original independent portable recovery trust required');
 const {pins,external_original_decision_pins,
  independent_historical_recovery_witness_rosters,external_recovery_observations,
  receipt_trust_by_snapshot_sha256,expected_archive_sha256}=trust;
 assert.ok(isSha(expected_archive_sha256),'Independent original recovery archive SHA required');
 const archiveBytes=JSON.stringify(archive);
 assert.ok(Buffer.byteLength(archiveBytes)<=8*1024*1024,'Portable recovery archive storage bound exceeded');
 assert.equal(sha(archiveBytes),expected_archive_sha256,'Portable recovery archive differs from independent SHA');
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,
  'Independently pinned original recovery history required');
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent original recovery history genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&
  Number.isSafeInteger(pins.floor_sequence)&&pins.floor_sequence>=1,
  'Independent recovery head/floor required');
 assert.ok(external_original_decision_pins&&
  Object.getPrototypeOf(external_original_decision_pins)===Object.prototype,
  'Independent historical original decision digest pins required');
 assert.ok(independent_historical_recovery_witness_rosters&&
  Object.getPrototypeOf(independent_historical_recovery_witness_rosters)===Object.prototype,
  'Independent original recovery witness roster pins required');
 assert.ok(receipt_trust_by_snapshot_sha256&&
  Object.getPrototypeOf(receipt_trust_by_snapshot_sha256)===Object.prototype,
  'Independent original archival receipt source trust required');
 assert.ok(Array.isArray(external_recovery_observations)&&
  external_recovery_observations.length<=128,
  'Bounded independent recovery observations required');
 const observations=new Map();
 for(const o of external_recovery_observations){
  assert.match(o?.recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid externally observed recovery ID');
  assert.ok(isSha(o.decision_sha256),'Invalid external recovery observation SHA');
  const old=observations.get(o.recovery_id);
  assert.ok(!old||old===o.decision_sha256,'Independent recovery observers report split view');
  observations.set(o.recovery_id,o.decision_sha256);
 }
 let previous=GENESIS_SHA256,priorDecision=GENESIS_SHA256,floorSeen=false;
 const spent=new Set(),usedSnapshots=new Set(),reports=[];
 for(let i=0;i<archive.entries.length;i++){
  const entry=archive.entries[i];
  assert.ok(entry&&Object.getPrototypeOf(entry)===Object.prototype,'Original recovery history record required');
  assert.deepEqual(Object.keys(entry).sort(),
   ['sequence','previous_sha256','previous_decision_sha256','evidence'].sort(),
   'Unexpected portable recovery entry fields');
  assert.equal(entry.sequence,i+1,'Portable recovery history gap or reordering');
  assert.equal(entry.previous_sha256,previous,'Portable recovery predecessor entry digest mismatch');
  assert.equal(entry.previous_decision_sha256,priorDecision,
   'Portable recovery predecessor decision digest mismatch');
  const ev=entry.evidence;
  assert.ok(ev&&Object.getPrototypeOf(ev)===Object.prototype,
   'Original independent recovery evidence required');
  assert.deepEqual(Object.keys(ev).sort(),EVIDENCE_FIELDS,
   'Unexpected portable recovery evidence fields');
  const id=ev.recovery_id;
  assert.match(id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid original recovery ID');
  assert.ok(!spent.has(id),'Portable recovery decision ID replay');
  assert.ok(Object.hasOwn(external_original_decision_pins,id),
   'Missing independently pinned original recovery decision SHA');
  assert.equal(ev.external_decision_sha256,external_original_decision_pins[id],
   'Original recovery decision digest differs from independent pin');
  assert.ok(Object.hasOwn(independent_historical_recovery_witness_rosters,id),
   'Missing independently pinned original recovery witness roster');
  assert.deepEqual(ev.trusted_recovery_witness_spki_sha256,
   independent_historical_recovery_witness_rosters[id],
   'Original recovery witness roster differs from independent pin');
  const snapshotSha=ev.expected_snapshot_sha256;
  assert.ok(isSha(snapshotSha)&&Object.hasOwn(archive.receipt_snapshots,snapshotSha),
   'Missing exact original archive receipt snapshot bytes');
  assert.ok(Object.hasOwn(receipt_trust_by_snapshot_sha256,snapshotSha),
   'Missing independent original receipt snapshot trust');
  const originalTrust=receipt_trust_by_snapshot_sha256[snapshotSha];
  assert.ok(originalTrust&&Object.getPrototypeOf(originalTrust)===Object.prototype,
   'Malformed original independent receipt source trust');
  assert.deepEqual(ev.pins,originalTrust.pins,
   'Original receipt history pins differ from independent trust');
  assert.deepEqual(ev.external_original_receipt_pins,originalTrust.external_original_receipt_pins,
   'Original receipt digests differ from independent trust');
  assert.deepEqual(ev.independent_archival_witness_rosters,originalTrust.independent_archival_witness_rosters,
   'Original archival witness roster differs from independent trust');
  assert.deepEqual(ev.external_receipt_observations,originalTrust.external_receipt_observations,
   'Original receipt observations differ from independent trust');
  const snapshot=decodeOriginal(archive.receipt_snapshots[snapshotSha],snapshotSha);
  const receipts=verifyArchiveReceiptHistory({entries:snapshot.entries,
   pins:originalTrust.pins,external_original_receipt_pins:originalTrust.external_original_receipt_pins,
   independent_archival_witness_rosters:originalTrust.independent_archival_witness_rosters,
   external_receipt_observations:originalTrust.external_receipt_observations});
  assert.equal(receipts.authorization,'DENY');
  assert.equal(receipts.release_approved,false);
  const expected=payloadFor({recovery_id:id,snapshot_sha256:snapshotSha,
   receipt_head_sha256:receipts.head_sha256,floor_sequence:receipts.floor_sequence,
   floor_sha256:receipts.floor_sha256,receipt_count:receipts.receipt_count,
   lock_present:ev.decision?.lock_present,lock_sha256:ev.decision?.lock_sha256});
  assert.deepEqual(ev.decision,expected,
   'Original recovery decision differs from verified historical snapshot and signed lock testimony');
  const digest=verifyWitnesses(ev,historicalPins(snapshot.entries));
  assert.equal(digest,external_original_decision_pins[id],
   'Original recovery Ed25519 signatures differ from independent SHA');
  const obs=observations.get(id);
  assert.ok(!obs||obs===digest,'Conflicting independent historical recovery publication');
  const entrySha=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(entrySha,pins.floor_sha256,'Independent portable recovery rollback floor mismatch');
   floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,recovery_id:id,
   decision_sha256:digest,receipt_snapshot_sha256:snapshotSha,
   lock_present:ev.decision.lock_present,entry_sha256:entrySha,
   independent_signatures_verified:2}));
  previous=entrySha;priorDecision=digest;spent.add(id);usedSnapshots.add(snapshotSha);
 }
 assert.equal(previous,pins.head_sha256,
  'Independent portable recovery history head mismatch');
 assert.ok(floorSeen,'Portable recovery records below independent rollback floor');
 assert.equal(usedSnapshots.size,Object.keys(archive.receipt_snapshots).length,
  'Unreferenced original receipt snapshot in recovery archive');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-recovery-witness-history/1',
  head_sha256:previous,recovery_count:reports.length,
  recoveries:Object.freeze(reports),portable_review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={SCHEMA,decodeOriginal,verifyPortableRecoveryHistory};
