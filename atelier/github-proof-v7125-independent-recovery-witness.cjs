'use strict';
// v7.125 — independent Ed25519 attestation of a verified archive-receipt
// snapshot and observed crash-lock state. Read-only, no lock clearance.
// All trust anchors and witness public key pins are provisioned out-of-band.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {recover,LOCK}=require('./github-proof-v7124-atomic-archive-receipt-history.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-ARCHIVE-RECOVERY-WITNESSES-V7125\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function observedLock(directory){
 const name=path.join(path.resolve(directory),LOCK);
 try{
  const st=fs.lstatSync(name);
  assert.ok(st.isFile()&&!st.isSymbolicLink(),'Invalid recovery lock type');
  assert.ok(st.size<=4096,'Unbounded recovery crash lock');
  const bytes=fs.readFileSync(name,{flag:fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)});
  assert.equal(bytes.length,st.size,'Recovery crash lock changed during observation');
  return {lock_present:true,lock_sha256:sha(bytes)};
 }catch(error){
  if(error?.code==='ENOENT')return {lock_present:false,lock_sha256:null};
  throw error;
 }
}
function payloadFor({recovery_id,snapshot_sha256,receipt_head_sha256,
 floor_sequence,floor_sha256,receipt_count,lock_present,lock_sha256}){
 assert.match(recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid independent recovery decision ID');
 assert.ok(isSha(snapshot_sha256)&&isSha(receipt_head_sha256)&&isSha(floor_sha256),
  'Missing independently pinned original snapshot/head/floor');
 assert.ok(Number.isSafeInteger(floor_sequence)&&floor_sequence>=1,
  'Invalid archive receipt floor sequence');
 assert.ok(Number.isSafeInteger(receipt_count)&&receipt_count>=1&&receipt_count<=64,
  'Invalid bounded historical receipt count');
 assert.equal(typeof lock_present,'boolean','Original observed crash-lock state required');
 assert.ok(lock_present?isSha(lock_sha256):lock_sha256===null,
  'Original observed crash-lock digest mismatch');
 return {schema:'palaco.citadel.atelier.independent-recovery-witness-decision/1',
  recovery_id,snapshot_sha256,receipt_head_sha256,floor_sequence,floor_sha256,
  receipt_count,lock_present,lock_sha256,purpose:'INDEPENDENT_REVIEW_ONLY',
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function historicalPins(entries){
 const ids=new Set();
 for(const entry of entries){
  for(const witness of entry.evidence.archival_witnesses)ids.add(witness.spki_sha256);
  for(const a of entry.evidence.archive.entries){
   for(const observer of [...a.evidence.previous_observers,...a.evidence.next_observers])
    ids.add(observer.spki_sha256);
  }
  for(const snapshotBytes of Object.values(entry.evidence.archive.custody_snapshots)){
   const snapshot=JSON.parse(snapshotBytes);
   for(const item of snapshot.entries){
    const t=item.evidence;
    for(const custodian of t.independent_custodians)ids.add(custodian.spki_sha256);
    for(const original of t.bundle.entries)
     for(const recoveryWitness of original.original.decision.independent_recovery_witnesses)
      ids.add(recoveryWitness.spki_sha256);
    for(const raw of Object.values(t.bundle.snapshots)){
     const receiptLedger=JSON.parse(raw);
     for(const record of receiptLedger.entries){
      ids.add(record.evidence.witness.spki_sha256);
      for(const reviewer of record.evidence.genesis.reviewers)ids.add(reviewer.spki_sha256);
      for(const t2 of record.evidence.transitions)
       for(const reviewer of t2.roster.reviewers)ids.add(reviewer.spki_sha256);
     }
    }
   }
  }
 }
 return ids;
}
function verifyRecoveryWitnesses({directory,pins,external_original_receipt_pins,
 independent_archival_witness_rosters,external_receipt_observations,
 expected_snapshot_sha256,recovery_id,decision,attestations,
 independent_recovery_witnesses,trusted_recovery_witness_spki_sha256,
 spent_recovery_ids,external_recovery_observations,external_decision_sha256}){
 assert.ok(isSha(expected_snapshot_sha256),'Independent original archive snapshot digest required');
 const stored=recover({directory,pins,external_original_receipt_pins,
  independent_archival_witness_rosters,external_receipt_observations,
  expected_snapshot_sha256});
 assert.equal(stored.verified.authorization,'DENY');
 const observed=observedLock(directory);
 const expected=payloadFor({recovery_id,snapshot_sha256:stored.snapshot_sha256,
  receipt_head_sha256:stored.verified.head_sha256,
  floor_sequence:stored.verified.floor_sequence,
  floor_sha256:stored.verified.floor_sha256,receipt_count:stored.verified.receipt_count,
  ...observed});
 assert.ok(decision&&Object.getPrototypeOf(decision)===Object.prototype,
  'Signed original recovery decision required');
 assert.deepEqual(decision,expected,'Recovery witnesses did not attest exact independently verified state');
 assert.ok(Array.isArray(spent_recovery_ids)&&spent_recovery_ids.length<=100000&&
  spent_recovery_ids.every(x=>typeof x==='string'),'Independent spent recovery ID history required');
 assert.ok(!spent_recovery_ids.includes(recovery_id),'Independent recovery ID replay');
 assert.ok(Array.isArray(independent_recovery_witnesses)&&
  independent_recovery_witnesses.length===2,'Exactly two independent recovery witnesses required');
 assert.ok(Array.isArray(trusted_recovery_witness_spki_sha256)&&
  trusted_recovery_witness_spki_sha256.length===2&&
  trusted_recovery_witness_spki_sha256.every(isSha)&&
  new Set(trusted_recovery_witness_spki_sha256).size===2,
  'Exactly two independently pinned recovery witness keys required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,
  'Exactly two independent recovery signatures required');
 const trusted=new Set(trusted_recovery_witness_spki_sha256);
 const historical=historicalPins(stored.entries);
 const roster=new Map(),usedKeys=new Set();
 for(const w of independent_recovery_witnesses){
  assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,
   'Plain original recovery witness required');
  assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid independent recovery witness ID');
  assert.ok(!roster.has(w.id),'Duplicate recovery witness ID');
  assert.equal(typeof w.public_key_pem,'string','Missing original recovery public key');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 recovery witnesses allowed');
  const pin=fingerprint(key);
  assert.equal(w.spki_sha256,pin,'Recovery witness key pin mismatch');
  assert.ok(trusted.has(pin),'Recovery witness has no independent external key pin');
  assert.ok(!historical.has(pin),'Recovery witness key overlaps historical signature authority');
  assert.ok(!usedKeys.has(pin),'Repeated recovery witness SPKI key');
  usedKeys.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([DOMAIN,Buffer.from(canonical(decision))]);
 const used=new Set();
 for(const receipt of attestations){
  const signer=roster.get(receipt?.witness_id);
  assert.ok(signer,'Untrusted original recovery witness signer');
  assert.ok(!used.has(receipt.witness_id),'Repeated original recovery witness signer');
  used.add(receipt.witness_id);
  assert.equal(receipt.spki_sha256,signer.pin,'Signed recovery witness pin mismatch');
  assert.match(receipt.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid recovery signature encoding');
  const sig=Buffer.from(receipt.signature,'base64url');
  assert.equal(sig.length,64,'Noncanonical recovery Ed25519 signature');
  assert.equal(sig.toString('base64url'),receipt.signature,'Noncanonical recovery signature encoding');
  assert.ok(crypto.verify(null,data,signer.key,sig),
   'Invalid independently signed original recovery decision');
 }
 const digest=sha(canonical({decision,attestations}));
 assert.ok(isSha(external_decision_sha256),'Independent original recovery decision digest required');
 assert.equal(digest,external_decision_sha256,'Independent original recovery decision digest mismatch');
 assert.ok(Array.isArray(external_recovery_observations)&&
  external_recovery_observations.length<=128,
  'Independent recovery decision observations required');
 const observations=new Map();
 for(const o of external_recovery_observations){
  assert.match(o?.recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid observed recovery ID');
  assert.ok(isSha(o.decision_sha256),'Invalid observed recovery decision digest');
  const previous=observations.get(o.recovery_id);
  assert.ok(!previous||previous===o.decision_sha256,
   'Independent sources report conflicting recovery decisions');
  observations.set(o.recovery_id,o.decision_sha256);
 }
 const original=observations.get(recovery_id);
 assert.ok(!original||original===digest,'Conflicting independent historical recovery decision');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-archive-recovery-attestation/1',
  recovery_id,decision_sha256:digest,
  snapshot_sha256:stored.snapshot_sha256,receipt_head_sha256:stored.verified.head_sha256,
  lock_present:observed.lock_present,
  independent_witnesses_verified:2,review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
// Read-only key provenance helper reused by the v7.128 portable verifier.
module.exports={DOMAIN,observedLock,payloadFor,historicalPins,verifyRecoveryWitnesses};
