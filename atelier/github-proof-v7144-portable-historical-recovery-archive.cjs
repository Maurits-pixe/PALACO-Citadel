'use strict';
// v7.144 — exact byte portable archive, read-only and independent of source FS.
// A fixed header frames the original v7.143 snapshot without re-encoding it.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {TextDecoder}=require('node:util');
const {SCHEMA,MAX_BYTES,snapshotText}=require('./github-proof-v7143-atomic-recovery-ledger.cjs');
const {verifyHistoricalRecoveryLedger}=require('./github-proof-v7142-historical-crash-recovery-ledger.cjs');
const HEADER='PALACO-CITADEL-HISTORICAL-RECOVERY-ARCHIVE/1\n';
const prefix=Buffer.from(HEADER,'ascii');
const MAX_ARCHIVE_BYTES=MAX_BYTES+prefix.length;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain portable archive record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected portable archive fields');
}
function verifyPortableRecoveryArchive({bytes,trust}){
 assert.ok(Buffer.isBuffer(bytes)&&Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype,
  'Ordinary portable archive Buffer required');
 assert.ok(bytes.length>prefix.length&&bytes.length<=MAX_ARCHIVE_BYTES,'Portable archive byte budget exceeded');
 fields(trust,['expected_archive_sha256','expected_snapshot_sha256','pins','external_recovery_anchors','external_observations']);
 assert.ok(isSha(trust.expected_archive_sha256)&&isSha(trust.expected_snapshot_sha256),'Independent archive and snapshot SHA anchors required');
 const copy=Buffer.from(bytes);
 const archive_sha256=sha(copy);
 assert.equal(archive_sha256,trust.expected_archive_sha256,'Portable recovery archive differs from independent SHA');
 assert.ok(copy.subarray(0,prefix.length).equals(prefix),'Invalid portable recovery archive header');
 const raw=copy.subarray(prefix.length),snapshot_sha256=sha(raw);
 assert.equal(snapshot_sha256,trust.expected_snapshot_sha256,'Original recovery snapshot differs from independent SHA');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
 const parsed=JSON.parse(text);
 fields(parsed,['schema','entries']);
 assert.equal(parsed.schema,SCHEMA,'Invalid stored historical recovery schema');
 assert.equal(snapshotText(parsed.entries),text,'Non-exact original recovery snapshot encoding');
 const r=verifyHistoricalRecoveryLedger({entries:parsed.entries,pins:trust.pins,
  external_recovery_anchors:trust.external_recovery_anchors,external_observations:trust.external_observations});
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.equal(r.lock_clearance_approved,false);assert.equal(r.current_lock_state_verified,false);
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-historical-recovery-archive/1',
  archive_sha256,snapshot_sha256,archive_byte_count:copy.length,snapshot_byte_count:raw.length,
  head_sha256:r.head_sha256,floor_sequence:r.floor_sequence,floor_sha256:r.floor_sha256,
  recovery_count:r.recovery_count,historically_locked_storage_ids:r.historically_locked_storage_ids,
  current_lock_state_verified:false,review_only_verified:true,authorization:'DENY',
  release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={HEADER,MAX_ARCHIVE_BYTES,verifyPortableRecoveryArchive};
