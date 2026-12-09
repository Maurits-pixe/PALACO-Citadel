'use strict';
// v7.141: read-only observation of a quiescent private POSIX store.
// A lock does not prove a crash; absence does not prove successful completion.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {historicalPins}=require('./github-proof-v7125-independent-recovery-witness.cjs');
const {LOCK,recover}=require('./github-proof-v7140-atomic-transport-ledger.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-CRASH-RECOVERY-ATTESTATION-V7141\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
const MAX_LOCK_BYTES=4096;
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain recovery record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected recovery fields');
}
function statKey(s){return [s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].map(String).join(':');}
function lockObservation(directory){
 const file=path.join(path.resolve(directory),LOCK);
 let s;try{s=fs.lstatSync(file,{bigint:true});}catch(e){if(e.code==='ENOENT')return {present:false,sha256:null,byte_count:0,identity:null};throw e;}
 assert.ok(s.isFile()&&s.nlink===1n&&s.size<=BigInt(MAX_LOCK_BYTES),'Invalid or oversized recovery lock');
 assert.ok(fs.constants.O_NOFOLLOW,'Recovery requires O_NOFOLLOW');
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const before=fs.fstatSync(fd,{bigint:true});
  assert.ok(before.isFile()&&before.nlink===1n&&statKey(before)===statKey(s),'Recovery lock changed before read');
  const bytes=Buffer.alloc(Number(before.size));let offset=0;
  while(offset<bytes.length){const n=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);assert.ok(n>0,'Truncated recovery lock');offset+=n;}
  assert.equal(statKey(fs.fstatSync(fd,{bigint:true})),statKey(before),'Recovery lock changed during read');
  assert.equal(statKey(fs.lstatSync(file,{bigint:true})),statKey(before),'Recovery lock path changed');
  return {present:true,sha256:sha(bytes),byte_count:bytes.length,identity:statKey(before)};
 }finally{fs.closeSync(fd);}
}
function observeRecovery({directory,pins,trust,expected_snapshot_sha256}){
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid recovery directory');
 const before=lockObservation(dir);
 const stored=recover({directory:dir,pins,trust,expected_snapshot_sha256});
 const after=lockObservation(dir);
 assert.deepEqual(after,before,'Recovery lock changed across verification');
 assert.equal(stored.lock_present,before.present,'Recovery lock observation disagrees with storage');
 return {stored,lock:{present:before.present,sha256:before.sha256,byte_count:before.byte_count}};
}
function twoPins(pins){
 assert.ok(Array.isArray(pins)&&pins.length===2&&pins.every(isSha)&&new Set(pins).size===2,'Two distinct independent recovery keys required');
 return [...pins].sort();
}
function payloadFor({recovery_id,storage_id,observation,witness_pins}){
 assert.ok(isId(recovery_id)&&isId(storage_id),'Invalid recovery or storage ID');
 const {stored,lock}=observation,v=stored.verified;
 assert.equal(v.authorization,'DENY');assert.equal(v.release_approved,false);
 return {schema:'palaco.citadel.atelier.crash-recovery-attestation/1',
  recovery_id,storage_id,snapshot_sha256:stored.snapshot_sha256,head_sha256:v.head_sha256,
  floor_sequence:v.floor_sequence,floor_sha256:v.floor_sha256,attestation_count:v.attestation_count,
  lock_present:lock.present,lock_sha256:lock.sha256,lock_byte_count:lock.byte_count,
  witness_pins:twoPins(witness_pins),purpose:'INDEPENDENT_REVIEW_ONLY',
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function originalPins(entries){
 const ids=new Set(),add=ws=>{for(const w of ws)ids.add(w.spki_sha256);};
 for(const entry of entries){
  const ev=entry.evidence;add(ev.witnesses);
  const archive=JSON.parse(Buffer.from(ev.archive_bytes_base64,'base64').toString('utf8'));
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
 return ids;
}
// Internal proof primitive: checks signatures against an already verified observation.
// Does not inspect storage or authenticate the observation's source on its own.
function verifySignedRecoveryObservation({observation,
 external_storage_id,external_recovery_id,external_witness_pins,external_recovery_sha256,
 payload,witnesses,attestations,spent_ids,external_observations}){
 const keys=twoPins(external_witness_pins);
 assert.deepEqual(payload,payloadFor({recovery_id:external_recovery_id,storage_id:external_storage_id,
  observation,witness_pins:keys}),'Recovery payload differs from verified observation');
 assert.ok(Array.isArray(spent_ids)&&spent_ids.length<=100000&&spent_ids.every(isId),'Bounded independent recovery spent IDs required');
 assert.ok(!spent_ids.includes(payload.recovery_id),'Recovery ID replay');
 assert.ok(Array.isArray(witnesses)&&witnesses.length===2&&Array.isArray(attestations)&&attestations.length===2,'Exactly two recovery witnesses and signatures required');
 const historic=originalPins(observation.stored.entries),roster=new Map(),used=new Set();
 for(const w of witnesses){
  fields(w,['id','public_key_pem','spki_sha256']);
  assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(w.id)&&!roster.has(w.id),'Invalid or duplicate recovery witness ID');
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=1024&&w.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----'),'Bounded recovery public key required');
  const key=crypto.createPublicKey(w.public_key_pem),pin=fingerprint(key);
  assert.equal(key.asymmetricKeyType,'ed25519','Ed25519 recovery witness required');
  assert.equal(w.spki_sha256,pin,'Recovery witness SPKI mismatch');
  assert.ok(keys.includes(pin)&&!used.has(pin),'Untrusted or repeated recovery key');
  assert.ok(!historic.has(pin),'Recovery key overlaps historical signer');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([Buffer.from(DOMAIN),Buffer.from(canonical(payload))]),signed=new Set();
 for(const a of attestations){
  fields(a,['witness_id','spki_sha256','signature']);
  const w=roster.get(a.witness_id);
  assert.ok(w&&!signed.has(a.witness_id),'Untrusted or repeated recovery signer');
  signed.add(a.witness_id);assert.equal(a.spki_sha256,w.pin,'Recovery signature SPKI mismatch');
  assert.ok(typeof a.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(a.signature),'Invalid recovery signature encoding');
  const sig=Buffer.from(a.signature,'base64url');
  assert.ok(sig.length===64&&sig.toString('base64url')===a.signature,'Noncanonical recovery signature');
  assert.ok(crypto.verify(null,data,w.key,sig),'Invalid recovery signature');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_recovery_sha256)&&digest===external_recovery_sha256,'Independent recovery digest mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded recovery observations required');
 const seen=new Map();
 for(const o of external_observations){
  fields(o,['recovery_id','recovery_sha256']);
  assert.ok(isId(o.recovery_id)&&isSha(o.recovery_sha256),'Invalid external recovery observation');
  assert.ok(!seen.has(o.recovery_id)||seen.get(o.recovery_id)===o.recovery_sha256,'External recovery split view');
  seen.set(o.recovery_id,o.recovery_sha256);
 }
 assert.ok(!seen.has(payload.recovery_id)||seen.get(payload.recovery_id)===digest,'Conflicting external recovery observation');
 return Object.freeze({...payload,witness_pins:Object.freeze([...keys]),schema:'palaco.citadel.atelier.verified-signed-recovery-observation/1',
  recovery_sha256:digest,independent_witnesses_verified:2,review_only_verified:true});
}
function verifyRecoveryAttestation({directory,pins,trust,expected_snapshot_sha256,
 external_storage_id,external_recovery_id,external_witness_pins,external_recovery_sha256,
 payload,witnesses,attestations,spent_ids,external_observations}){
 const observation=observeRecovery({directory,pins,trust,expected_snapshot_sha256});
 const verified=verifySignedRecoveryObservation({observation,external_storage_id,external_recovery_id,
  external_witness_pins,external_recovery_sha256,payload,witnesses,attestations,spent_ids,external_observations});
 return Object.freeze({...verified,schema:'palaco.citadel.atelier.verified-crash-recovery-attestation/1'});
}
module.exports={DOMAIN,MAX_LOCK_BYTES,observeRecovery,payloadFor,verifyRecoveryAttestation,verifySignedRecoveryObservation};
