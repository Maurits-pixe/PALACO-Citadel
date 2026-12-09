'use strict';
// v7.138: offline signed transport observation; no delivery or release authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {MAX_BYTES}=require('./github-proof-v7136-portable-custody-archive-history.cjs');
const {verifyExactPortableArchive}=require('./github-proof-v7137-exact-portable-archive-ingress.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-OFFLINE-TRANSPORT-ATTESTATION-V7138\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
function exactFields(o,fields){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain record required');
 assert.deepEqual(Object.keys(o).sort(),[...fields].sort(),'Unexpected record fields');
}
function twoPins(pins){
 assert.ok(Array.isArray(pins)&&pins.length===2&&pins.every(isSha)&&new Set(pins).size===2,
  'Two distinct independently pinned transport keys required');
 return [...pins].sort();
}
function payloadFor({attestation_id,verified,witness_pins}){
 assert.ok(isId(attestation_id),'Invalid transport attestation ID');
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 return {schema:'palaco.citadel.atelier.offline-transport-attestation/1',
  attestation_id,archive_sha256:verified.exact_transport_sha256,
  transport_byte_count:verified.exact_transport_byte_count,
  snapshot_sha256:verified.snapshot_sha256,head_sha256:verified.head_sha256,
  floor_sequence:verified.floor_sequence,floor_sha256:verified.floor_sha256,
  receipt_count:verified.receipt_count,witness_pins:twoPins(witness_pins),
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',release_approved:false,
  go13:'DRAFT / HOLD / DENY'};
}
// Traverse the verified format's original signing rosters, including embedded snapshots.
function originalPins(archive){
 const pins=new Set();
 const add=roster=>{for(const w of roster)pins.add(w.spki_sha256);};
 for(const entry of JSON.parse(archive.snapshot_bytes).entries){
  const ev=entry.evidence;add(ev.independent_archive_witnesses);
  for(const item of JSON.parse(ev.archive.custody_snapshot_bytes).entries){
   const nested=item.evidence;add(nested.independent_custody_witnesses);
   for(const recovery of nested.archive.entries)add(recovery.evidence.independent_recovery_witnesses);
   for(const raw of Object.values(nested.archive.receipt_snapshots))
    for(const pin of historicalPins(JSON.parse(raw).entries))pins.add(pin);
  }
 }
 return pins;
}
function verifyTransportAttestation({bytes,trust,payload,attestations,witnesses,
 external_witness_pins,external_attestation_id,external_attestation_sha256,
 spent_ids,external_observations}){
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=MAX_BYTES&&
  Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype,'Bounded ordinary transport Buffer required');
 const copy=Buffer.from(bytes);
 const verified=verifyExactPortableArchive({bytes:copy,trust});
 const pins=twoPins(external_witness_pins);
 assert.ok(isId(external_attestation_id),'Independent attestation ID required');
 assert.deepEqual(payload,payloadFor({attestation_id:external_attestation_id,verified,witness_pins:pins}),
  'Transport payload differs from independently verified state');
 assert.ok(Array.isArray(spent_ids)&&spent_ids.length<=100000&&spent_ids.every(isId),
  'Bounded independent spent ID history required');
 assert.ok(!spent_ids.includes(payload.attestation_id),'Transport attestation replay');
 assert.ok(Array.isArray(witnesses)&&witnesses.length===2&&
  Array.isArray(attestations)&&attestations.length===2,'Exactly two transport witnesses and signatures required');
 const historical=originalPins(JSON.parse(copy.toString('utf8')));
 const roster=new Map(),used=new Set();
 for(const w of witnesses){
  exactFields(w,['id','public_key_pem','spki_sha256']);
  assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(w.id)&&!roster.has(w.id),
   'Invalid or duplicate transport witness ID');
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=1024&&
   w.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----'),'Bounded public key PEM required');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Ed25519 transport witness required');
  const pin=fingerprint(key);
  assert.equal(w.spki_sha256,pin,'Transport witness SPKI mismatch');
  assert.ok(pins.includes(pin)&&!used.has(pin),'Untrusted or repeated transport witness key');
  assert.ok(!historical.has(pin),'Transport key overlaps original historical signer');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([Buffer.from(DOMAIN),Buffer.from(canonical(payload))]),signed=new Set();
 for(const a of attestations){
  exactFields(a,['witness_id','spki_sha256','signature']);
  const w=roster.get(a.witness_id);
  assert.ok(w&&!signed.has(a.witness_id),'Untrusted or repeated transport signer');
  signed.add(a.witness_id);assert.equal(a.spki_sha256,w.pin,'Transport signature SPKI mismatch');
  assert.ok(typeof a.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(a.signature),
   'Invalid transport signature encoding');
  const sig=Buffer.from(a.signature,'base64url');
  assert.ok(sig.length===64&&sig.toString('base64url')===a.signature,'Noncanonical transport signature');
  assert.ok(crypto.verify(null,data,w.key,sig),'Invalid transport signature');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_attestation_sha256)&&digest===external_attestation_sha256,
  'Independent transport attestation SHA mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,
  'Bounded independent observations required');
 const observations=new Map();
 for(const obs of external_observations){
  exactFields(obs,['attestation_id','attestation_sha256']);
  assert.ok(isId(obs.attestation_id)&&isSha(obs.attestation_sha256),'Invalid external transport observation');
  assert.ok(!observations.has(obs.attestation_id)||observations.get(obs.attestation_id)===obs.attestation_sha256,
   'External transport split view');
  observations.set(obs.attestation_id,obs.attestation_sha256);
 }
 assert.ok(!observations.has(payload.attestation_id)||observations.get(payload.attestation_id)===digest,
  'Conflicting external transport observation');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-offline-transport-attestation/1',
  attestation_id:payload.attestation_id,attestation_sha256:digest,
  archive_sha256:verified.exact_transport_sha256,transport_byte_count:verified.exact_transport_byte_count,
  snapshot_sha256:verified.snapshot_sha256,head_sha256:verified.head_sha256,
  independent_witnesses_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,payloadFor,verifyTransportAttestation};
