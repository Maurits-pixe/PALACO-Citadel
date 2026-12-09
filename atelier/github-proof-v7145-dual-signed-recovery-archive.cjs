'use strict';
// v7.145 — independent signatures over verified portable archive bytes.
// Witness statements are custody observations, not proof of actual delivery.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {HEADER,MAX_ARCHIVE_BYTES,verifyPortableRecoveryArchive}=
 require('./github-proof-v7144-portable-historical-recovery-archive.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-PORTABLE-RECOVERY-CUSTODY-V7145\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain custody record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected custody fields');
}
function twoPins(pins){
 assert.ok(Array.isArray(pins)&&pins.length===2&&pins.every(isSha)&&new Set(pins).size===2,'Two distinct independently pinned custody keys required');
 return [...pins].sort();
}
function payloadFor({custody_id,custodian_id,verified,witness_pins}){
 assert.ok(isId(custody_id)&&isId(custodian_id),'Invalid custody or custodian ID');
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.equal(verified.lock_clearance_approved,false);
 return {schema:'palaco.citadel.atelier.portable-recovery-custody-attestation/1',
  custody_id,custodian_id,archive_sha256:verified.archive_sha256,snapshot_sha256:verified.snapshot_sha256,
  archive_byte_count:verified.archive_byte_count,snapshot_byte_count:verified.snapshot_byte_count,
  head_sha256:verified.head_sha256,floor_sequence:verified.floor_sequence,floor_sha256:verified.floor_sha256,
  recovery_count:verified.recovery_count,historically_locked_storage_ids:[...verified.historically_locked_storage_ids],
  witness_pins:twoPins(witness_pins),purpose:'INDEPENDENT_REVIEW_ONLY',
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function originalPins(bytes){
 const ids=new Set(),add=ws=>{for(const w of ws)ids.add(w.spki_sha256);};
 const outer=JSON.parse(bytes.subarray(Buffer.byteLength(HEADER)).toString('utf8'));
 for(const recovery of outer.entries){
  const ev=recovery.evidence;add(ev.witnesses);
  for(const entry of JSON.parse(ev.snapshot_bytes).entries){
   const t=entry.evidence;add(t.witnesses);
   const archive=JSON.parse(Buffer.from(t.archive_bytes_base64,'base64').toString('utf8'));
   for(const rec of JSON.parse(archive.snapshot_bytes).entries){
    const e=rec.evidence;add(e.independent_archive_witnesses);
    for(const item of JSON.parse(e.archive.custody_snapshot_bytes).entries){
     const n=item.evidence;add(n.independent_custody_witnesses);
     for(const r of n.archive.entries)add(r.evidence.independent_recovery_witnesses);
     for(const raw of Object.values(n.archive.receipt_snapshots))
      for(const pin of historicalPins(JSON.parse(raw).entries))ids.add(pin);
    }
   }
  }
 }
 return ids;
}
function verifyArchiveCustody({bytes,trust,payload,witnesses,attestations,
 external_custody_id,external_custodian_id,external_witness_pins,external_custody_sha256,spent_ids,external_observations}){
 assert.ok(Buffer.isBuffer(bytes)&&Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype&&
  bytes.length>0&&bytes.length<=MAX_ARCHIVE_BYTES,'Bounded ordinary custody archive Buffer required');
 const copy=Buffer.from(bytes),verified=verifyPortableRecoveryArchive({bytes:copy,trust});
 const pins=twoPins(external_witness_pins);
 assert.deepEqual(payload,payloadFor({custody_id:external_custody_id,custodian_id:external_custodian_id,
  verified,witness_pins:pins}),'Custody payload differs from independently verified archive');
 assert.ok(Array.isArray(spent_ids)&&spent_ids.length<=100000&&spent_ids.every(isId),'Bounded independent custody spent IDs required');
 assert.ok(!spent_ids.includes(payload.custody_id),'Custody ID replay');
 assert.ok(Array.isArray(witnesses)&&witnesses.length===2&&Array.isArray(attestations)&&attestations.length===2,'Exactly two custody witnesses and signatures required');
 const historic=originalPins(copy),roster=new Map(),used=new Set();
 for(const w of witnesses){
  fields(w,['id','public_key_pem','spki_sha256']);
  assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(w.id)&&!roster.has(w.id),'Invalid or duplicate custody witness ID');
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=1024&&w.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----'),'Bounded custody public key required');
  const key=crypto.createPublicKey(w.public_key_pem),pin=fingerprint(key);
  assert.equal(key.asymmetricKeyType,'ed25519','Ed25519 custody witness required');
  assert.equal(w.spki_sha256,pin,'Custody witness SPKI mismatch');
  assert.ok(pins.includes(pin)&&!used.has(pin),'Untrusted or repeated custody key');
  assert.ok(!historic.has(pin),'Custody key overlaps historical signer');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([Buffer.from(DOMAIN),Buffer.from(canonical(payload))]),signed=new Set();
 for(const a of attestations){
  fields(a,['witness_id','spki_sha256','signature']);
  const w=roster.get(a.witness_id);
  assert.ok(w&&!signed.has(a.witness_id),'Untrusted or repeated custody signer');
  signed.add(a.witness_id);assert.equal(a.spki_sha256,w.pin,'Custody signature SPKI mismatch');
  assert.ok(typeof a.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(a.signature),'Invalid custody signature encoding');
  const sig=Buffer.from(a.signature,'base64url');
  assert.ok(sig.length===64&&sig.toString('base64url')===a.signature,'Noncanonical custody signature');
  assert.ok(crypto.verify(null,data,w.key,sig),'Invalid custody signature');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_custody_sha256)&&digest===external_custody_sha256,'Independent custody digest mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded external custody observations required');
 const seen=new Map();
 for(const o of external_observations){
  fields(o,['custody_id','custody_sha256']);
  assert.ok(isId(o.custody_id)&&isSha(o.custody_sha256),'Invalid external custody observation');
  assert.ok(!seen.has(o.custody_id)||seen.get(o.custody_id)===o.custody_sha256,'External custody split view');
  seen.set(o.custody_id,o.custody_sha256);
 }
 assert.ok(!seen.has(payload.custody_id)||seen.get(payload.custody_id)===digest,'Conflicting external custody observation');
 return Object.freeze({...payload,schema:'palaco.citadel.atelier.verified-portable-recovery-custody/1',
  witness_pins:Object.freeze([...pins]),historically_locked_storage_ids:verified.historically_locked_storage_ids,
  custody_sha256:digest,independent_witnesses_verified:2,current_lock_state_verified:false,
  physical_delivery_verified:false,review_only_verified:true});
}
// originalPins is a traversal helper, not a verifier; use only after exact archive verification.
module.exports={DOMAIN,payloadFor,verifyArchiveCustody,originalPins};
