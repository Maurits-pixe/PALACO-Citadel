'use strict';
// v7.136 — portable, read-only offline recovery proof for exact v7.135
// custody archive receipt snapshot bytes. Never opens source filesystem,
// network, executes custody transfer, clears locks or grants release.
// Independent trust anchors MUST be supplied out of band.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {GENESIS_SHA256,verifyCustodyArchiveReceiptHistory}=
 require('./github-proof-v7134-custody-archive-receipt-history.cjs');
const SCHEMA='palaco.citadel.atelier.portable-custody-archive-receipt-history/1';
const SNAPSHOT_SCHEMA='palaco.citadel.atelier.stored-custody-archive-history/1';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function decodeSnapshot(bytes,expected){
 assert.equal(typeof bytes,'string','Exact original v7.135 custody archive snapshot bytes required');
 assert.ok(Buffer.byteLength(bytes)>0&&Buffer.byteLength(bytes)<=MAX_BYTES,
  'Empty or oversized original custody archive receipt snapshot');
 assert.ok(isSha(expected),'Independently anchored original custody archive snapshot SHA required');
 assert.equal(sha(bytes),expected,
  'Original custody archive receipt snapshot differs from independent SHA');
 const snapshot=JSON.parse(bytes);
 assert.ok(snapshot&&Object.getPrototypeOf(snapshot)===Object.prototype,
  'Plain original custody archive receipt snapshot required');
 assert.deepEqual(Object.keys(snapshot).sort(),['entries','schema'],
  'Unexpected original custody archive receipt snapshot fields');
 assert.equal(snapshot.schema,SNAPSHOT_SCHEMA,
  'Wrong original custody archive receipt snapshot schema');
 assert.ok(Array.isArray(snapshot.entries)&&snapshot.entries.length>=1&&snapshot.entries.length<=64,
  'Bounded nonempty original custody archive receipt entries required');
 assert.equal(JSON.stringify(snapshot),bytes,
  'Original custody archive receipt snapshot encoding changed');
 return snapshot;
}
function verifyPortableCustodyArchiveHistory({archive,trust}){
 assert.ok(archive&&Object.getPrototypeOf(archive)===Object.prototype,
  'Plain portable custody archive receipt history required');
 assert.deepEqual(Object.keys(archive).sort(),['schema','snapshot_bytes'],
  'Unexpected portable custody archive receipt fields');
 assert.equal(archive.schema,SCHEMA,'Wrong portable custody archive receipt schema');
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,
  'Independent portable custody archive receipt trust required');
 assert.ok(isSha(trust.expected_archive_sha256),
  'Independently pinned portable custody archive SHA required');
 assert.ok(isSha(trust.expected_snapshot_sha256),
  'Independently pinned exact custody archive snapshot SHA required');
 assert.deepEqual(Object.keys(trust).sort(),[
  'expected_archive_sha256','expected_snapshot_sha256','pins',
  'external_original_receipt_pins','independent_historical_archive_witness_rosters',
  'external_receipt_observations'].sort(),
  'Independent portable custody archive receipt trust fields missing or unexpected');
 const bytes=JSON.stringify(archive);
 assert.ok(Buffer.byteLength(bytes)>0&&Buffer.byteLength(bytes)<=MAX_BYTES,
  'Portable custody archive exceeds resource bounds');
 assert.equal(sha(bytes),trust.expected_archive_sha256,
  'Portable custody archive differs from independent external SHA anchor');
 const snapshot=decodeSnapshot(archive.snapshot_bytes,trust.expected_snapshot_sha256);
 assert.ok(trust.pins&&Object.getPrototypeOf(trust.pins)===Object.prototype,
  'Independent original custody archive history roots required');
 assert.equal(trust.pins.genesis_sha256,GENESIS_SHA256,
  'Original custody archive history genesis differs from external anchor');
 const verified=verifyCustodyArchiveReceiptHistory({
  entries:snapshot.entries,pins:trust.pins,
  external_original_receipt_pins:trust.external_original_receipt_pins,
  independent_historical_archive_witness_rosters:
   trust.independent_historical_archive_witness_rosters,
  external_receipt_observations:trust.external_receipt_observations});
 assert.equal(verified.authorization,'DENY');
 assert.equal(verified.release_approved,false);
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-custody-archive-history/1',
  archive_sha256:trust.expected_archive_sha256,
  snapshot_sha256:trust.expected_snapshot_sha256,
  head_sha256:verified.head_sha256,
  floor_sequence:verified.floor_sequence,
  floor_sha256:verified.floor_sha256,
  receipt_count:verified.receipt_count,
  portable_review_only_verified:true,authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'});
}
module.exports={SCHEMA,SNAPSHOT_SCHEMA,MAX_BYTES,decodeSnapshot,verifyPortableCustodyArchiveHistory};
