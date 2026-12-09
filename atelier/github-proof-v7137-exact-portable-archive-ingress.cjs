'use strict';
// Exact transport bytes, not a caller-reconstructed object. Review only.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {TextDecoder}=require('node:util');
const {MAX_BYTES,verifyPortableCustodyArchiveHistory}=
 require('./github-proof-v7136-portable-custody-archive-history.cjs');
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const isSha=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
function verifyExactPortableArchive({bytes,trust}){
 assert.ok(Buffer.isBuffer(bytes),'Exact portable archive Buffer required');
 assert.ok(bytes.length>0&&bytes.length<=MAX_BYTES,'Portable archive byte budget exceeded');
 // Shared buffers can change during copying; require ordinary backing memory.
 assert.equal(Object.getPrototypeOf(bytes.buffer),ArrayBuffer.prototype,
  'Shared or nonstandard archive backing memory rejected');
 const copy=Buffer.from(bytes);
 assert.ok(trust&&Object.getPrototypeOf(trust)===Object.prototype,
  'Independent portable archive trust required');
 const expected=trust.expected_archive_sha256;
 assert.ok(isSha(expected),'Independent exact archive SHA required');
 const digest=sha(copy);
 assert.equal(digest,expected,'Exact archive transport SHA mismatch');
 // Preserve a BOM so it is rejected by the JSON parser rather than removed.
 const decoded=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(copy);
 const archive=JSON.parse(decoded);
 // The v7.136 format is JSON.stringify encoding, not general JSON or JCS.
 // Reject duplicates, alternate escapes, whitespace and replacement decoding.
 assert.ok(Buffer.from(JSON.stringify(archive),'utf8').equals(copy),
  'Non-exact portable archive JSON encoding');
 const verified=verifyPortableCustodyArchiveHistory({archive,trust});
 assert.equal(verified.archive_sha256,digest,'Verified archive SHA differs from transport');
 assert.equal(verified.authorization,'DENY');
 assert.equal(verified.release_approved,false);
 return Object.freeze({...verified,
  schema:'palaco.citadel.atelier.verified-exact-portable-archive/1',
  exact_transport_sha256:digest,exact_transport_byte_count:copy.length,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={verifyExactPortableArchive};
