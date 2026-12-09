'use strict';
// v7.149 — offline verification of a binary framed archive, succession and
// original revocation snapshot. Independent anchors are never taken from the bundle.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {TextDecoder}=require('node:util');
const {MAX_ARCHIVE_BYTES}=require('./github-proof-v7144-portable-historical-recovery-archive.cjs');
const {MAX_ENTRIES}=require('./github-proof-v7146-recovery-custody-succession.cjs');
const {verifyRevokedCustodySuccession}=require('./github-proof-v7147-custody-witness-revocation.cjs');
const {SCHEMA,MAX_BYTES,snapshotText}=require('./github-proof-v7148-atomic-custody-revocation.cjs');
const HEADER='PALACO-CITADEL-PORTABLE-REVOCATION-ARCHIVE/1\n';
const prefix=Buffer.from(HEADER,'ascii');
const FRAME_BYTES=prefix.length+12;
const MAX_SUCCESSION_BYTES=512*1024;
const MAX_BUNDLE_BYTES=FRAME_BYTES+MAX_ARCHIVE_BYTES+MAX_SUCCESSION_BYTES+MAX_BYTES;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain revocation archive record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected revocation archive fields');
}
function ordinary(bytes){return Buffer.isBuffer(bytes)&&Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype;}
function bounds(a,b,c){
 assert.ok(a>0&&a<=MAX_ARCHIVE_BYTES&&b>0&&b<=MAX_SUCCESSION_BYTES&&c>0&&c<=MAX_BYTES,'Revocation archive component byte budget exceeded');
}
function packArchive({archive_bytes,succession_bytes,revocation_snapshot_bytes}){
 assert.ok([archive_bytes,succession_bytes,revocation_snapshot_bytes].every(ordinary),'Ordinary component Buffers required');
 bounds(archive_bytes.length,succession_bytes.length,revocation_snapshot_bytes.length);
 const lengths=Buffer.alloc(12);
 [archive_bytes,succession_bytes,revocation_snapshot_bytes].forEach((b,i)=>lengths.writeUInt32BE(b.length,i*4));
 // Framing only; caller must independently verify before relying on output.
 return Buffer.concat([prefix,lengths,archive_bytes,succession_bytes,revocation_snapshot_bytes]);
}
function exactJSON(raw){
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),value=JSON.parse(text);
 assert.equal(JSON.stringify(value),text,'Non-exact revocation archive JSON encoding');
 return {text,value};
}
function verifyPortableRevocationArchive({bytes,trust}){
 assert.ok(ordinary(bytes),'Ordinary portable revocation archive Buffer required');
 assert.ok(bytes.length>FRAME_BYTES&&bytes.length<=MAX_BUNDLE_BYTES,'Portable revocation archive byte budget exceeded');
 fields(trust,['expected_bundle_sha256','expected_succession_sha256','expected_revocation_snapshot_sha256',
  'archive_trust','succession_pins','external_custody_anchors','external_observations',
  'revocation_pins','governance_witnesses','external_governance_pins']);
 assert.ok([trust.expected_bundle_sha256,trust.expected_succession_sha256,trust.expected_revocation_snapshot_sha256].every(isSha),'Independent bundle and component SHA anchors required');
 const copy=Buffer.from(bytes),bundle_sha256=sha(copy);
 assert.equal(bundle_sha256,trust.expected_bundle_sha256,'Portable revocation bundle differs from independent SHA');
 assert.ok(copy.subarray(0,prefix.length).equals(prefix),'Invalid portable revocation archive header');
 const a=copy.readUInt32BE(prefix.length),b=copy.readUInt32BE(prefix.length+4),c=copy.readUInt32BE(prefix.length+8);
 bounds(a,b,c);
 assert.equal(copy.length,FRAME_BYTES+a+b+c,'Revocation archive frame length mismatch');
 const archive=copy.subarray(FRAME_BYTES,FRAME_BYTES+a),
  succession=copy.subarray(FRAME_BYTES+a,FRAME_BYTES+a+b),
  raw=copy.subarray(FRAME_BYTES+a+b);
 assert.equal(sha(succession),trust.expected_succession_sha256,'Succession bytes differ from independent SHA');
 assert.equal(sha(raw),trust.expected_revocation_snapshot_sha256,'Revocation snapshot differs from independent SHA');
 const entries=exactJSON(succession).value;
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded archived succession required');
 const {text,value}=exactJSON(raw);
 fields(value,['schema','archive_sha256','governance_pins','revocations']);
 assert.equal(value.schema,SCHEMA,'Invalid archived revocation snapshot schema');
 assert.equal(snapshotText(value),text,'Non-exact original revocation snapshot encoding');
 assert.equal(value.archive_sha256,trust.archive_trust.expected_archive_sha256,'Archived revocation archive identity mismatch');
 assert.deepEqual(value.governance_pins,[...trust.external_governance_pins].sort(),'Archived revocation governance identity mismatch');
 const r=verifyRevokedCustodySuccession({bytes:archive,trust:trust.archive_trust,entries,pins:trust.succession_pins,
  external_custody_anchors:trust.external_custody_anchors,external_observations:trust.external_observations,
  revocations:value.revocations,revocation_pins:trust.revocation_pins,
  governance_witnesses:trust.governance_witnesses,external_governance_pins:trust.external_governance_pins});
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
 return Object.freeze({schema:'palaco.citadel.atelier.verified-portable-revocation-archive/1',
  bundle_sha256,bundle_byte_count:copy.length,archive_sha256:r.archive_sha256,
  succession_sha256:trust.expected_succession_sha256,revocation_snapshot_sha256:trust.expected_revocation_snapshot_sha256,
  succession_head_sha256:r.head_sha256,revocation_head_sha256:r.revocation_head_sha256,
  custody_count:r.custody_count,revocation_count:r.revocation_count,revoked_keys:r.revoked_keys,
  blocked_outgoing_keys:r.blocked_outgoing_keys,next_handoff_blocked:r.next_handoff_blocked,
  historically_locked_storage_ids:r.historically_locked_storage_ids,physical_delivery_verified:false,
  current_lock_state_verified:false,live_revocation_freshness_verified:false,review_only_verified:true,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={HEADER,FRAME_BYTES,MAX_SUCCESSION_BYTES,MAX_BUNDLE_BYTES,packArchive,verifyPortableRevocationArchive};
