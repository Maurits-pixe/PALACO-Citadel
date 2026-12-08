'use strict';
// v7.132 — pure offline portable signed recovery custody history.
// The archive binds EXACT v7.131 snapshot bytes; independent pins and
// original signed receipt trust MUST originate out-of-band.
// Never reads a historical path or grants publication/release authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {GENESIS_SHA256,verifyRecoveryCustodyReceiptHistory}=
 require('./github-proof-v7130-recovery-custody-receipt-history.cjs');
const SCHEMA='palaco.citadel.atelier.portable-recovery-custody-history/1';
const SNAPSHOT_SCHEMA='palaco.citadel.atelier.stored-recovery-custody-history/1';
const MAX_BYTES=8*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function decodeSnapshot(bytes,expected){
 assert.equal(typeof bytes,'string','Exact historical recovery custody snapshot bytes required');
 assert.ok(Buffer.byteLength(bytes)>0&&Buffer.byteLength(bytes)<=MAX_BYTES,
  'Empty or unbounded historical recovery custody snapshot');
 assert.ok(isSha(expected)&&sha(bytes)===expected,
  'Original recovery custody snapshot SHA differs from independent anchor');
 const snapshot=JSON.parse(bytes);
 assert.ok(snapshot&&Object.getPrototypeOf(snapshot)===Object.prototype,
  'Plain original recovery custody snapshot required');
 assert.deepEqual(Object.keys(snapshot).sort(),['entries','schema'],
  'Unexpected original recovery custody snapshot fields');
 assert.equal(snapshot.schema,SNAPSHOT_SCHEMA,
  'Unexpected original recovery custody snapshot schema');
 assert.ok(Array.isArray(snapshot.entries)&&snapshot.entries.length>=1&&
  snapshot.entries.length<=64,'Bounded original recovery custody entries required');
 assert.equal(JSON.stringify(snapshot),bytes,
  'Original recovery custody snapshot encoding has changed');
 return snapshot;
}
function verifyPortableRecoveryCustodyHistory({archive,trust}){
 assert.ok(archive&&Object.getPrototypeOf(archive)===Object.prototype,
  'Plain portable recovery custody archive required');
 assert.deepEqual(Object.keys(archive).sort(),['custody_snapshot_bytes','schema'],
  'Unexpected portable recovery custody archive fields');
 assert.equal(archive.schema,SCHEMA,'Wrong portable recovery custody archive schema');
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,
  'Independent recovery custody archive trust required');
 assert.deepEqual(Object.keys(trust).sort(),[
  'expected_archive_sha256','expected_snapshot_sha256','pins',
  'external_original_receipt_pins','independent_historical_custody_witness_rosters',
  'external_receipt_observations'].sort(),
  'Independent portable recovery custody trust fields missing or unexpected');
 assert.ok(isSha(trust.expected_archive_sha256),
  'Independently anchored original portable recovery custody archive SHA required');
 assert.ok(isSha(trust.expected_snapshot_sha256),
  'Independent exact original recovery custody snapshot SHA required');
 const encoded=JSON.stringify(archive);
 assert.ok(Buffer.byteLength(encoded)>0&&Buffer.byteLength(encoded)<=MAX_BYTES,
  'Portable recovery custody archive exceeds resource budget');
 assert.equal(sha(encoded),trust.expected_archive_sha256,
  'Portable recovery custody archive differs from independent external anchor');
 const snapshot=decodeSnapshot(archive.custody_snapshot_bytes,trust.expected_snapshot_sha256);
 assert.ok(trust.pins&&Object.getPrototypeOf(trust.pins)===Object.prototype,
  'Independent original recovery custody history pins required');
 assert.equal(trust.pins.genesis_sha256,GENESIS_SHA256,
  'Original recovery custody genesis differs from independent anchor');
 const verified=verifyRecoveryCustodyReceiptHistory({
  entries:snapshot.entries,pins:trust.pins,
  external_original_receipt_pins:trust.external_original_receipt_pins,
  independent_historical_custody_witness_rosters:
   trust.independent_historical_custody_witness_rosters,
  external_receipt_observations:trust.external_receipt_observations});
 assert.equal(verified.authorization,'DENY');
 assert.equal(verified.release_approved,false);
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-recovery-custody-history/1',
  archive_sha256:trust.expected_archive_sha256,
  snapshot_sha256:trust.expected_snapshot_sha256,
  head_sha256:verified.head_sha256,receipt_count:verified.receipt_count,
  floor_sequence:verified.floor_sequence,floor_sha256:verified.floor_sha256,
  portable_review_only_verified:true,authorization:'DENY',
  release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={SCHEMA,SNAPSHOT_SCHEMA,MAX_BYTES,decodeSnapshot,verifyPortableRecoveryCustodyHistory};
