'use strict';
// v7.111 — read-only, two-witness, signed recovery decision for a single-host ledger.
// Does not steal locks, change stored evidence, publish trust pins or authorize release.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {inspect,LOCK}=require('./github-proof-v7110-atomic-ledger-store.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-INDEPENDENT-RECOVERY-WITNESSES-V7111\0');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function recoveryPayload({recovery_id,verified,snapshot_sha256,lock_present}){
 assert.match(recovery_id||'',/^[A-Za-z0-9_-]{16,96}$/,'Invalid recovery decision ID');
 assert.ok(verified&&verified.verified_review_only===true,'Verified historical ledger required');
 assert.equal(verified.authorization,'DENY');
 assert.equal(verified.release_approved,false);
 assert.ok(isSha(snapshot_sha256),'Invalid snapshot hash');
 assert.equal(typeof lock_present,'boolean','Explicit lock state required');
 return Object.freeze({schema:'palaco.citadel.atelier.independent-recovery-decision/1',
  recovery_id,ledger_head_sha256:verified.head_sha256,
  ledger_floor_sequence:verified.floor_sequence,
  ledger_floor_sha256:verified.floor_sha256,
  latest_sequence:verified.last_sequence,snapshot_sha256,lock_present,
  decision:lock_present?'HOLD_LOCKED_MANUAL_REVIEW':'VERIFIED_REVIEW_ONLY',
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
function lockState(directory){
 const name=path.join(path.resolve(directory),LOCK);
 try{
  const stat=fs.lstatSync(name);
  assert.ok(stat.isFile()&&!stat.isSymbolicLink(),'Invalid recovery lock type');
  return true;
 }catch(error){if(error.code==='ENOENT')return false;throw error;}
}
function verifyRecovery({directory,anchors,trust,recovery_id,attestations,
 independent_recovery_witnesses,spent_recovery_ids,expected_snapshot_sha256}){
 assert.ok(isSha(expected_snapshot_sha256),'Missing independently pinned snapshot digest');
 assert.ok(Array.isArray(spent_recovery_ids)&&spent_recovery_ids.length<=100000,
  'Independent spent recovery ID registry required');
 assert.ok(spent_recovery_ids.every(x=>typeof x==='string'),'Invalid spent recovery ID registry');
 assert.ok(!spent_recovery_ids.includes(recovery_id),'Previously spent recovery decision ID');
 assert.ok(Array.isArray(independent_recovery_witnesses)&&
  independent_recovery_witnesses.length>=2&&independent_recovery_witnesses.length<=64,
  'At least two independent recovery witness trust entries required');
 assert.ok(Array.isArray(attestations)&&attestations.length===2,
  'Exactly two independent signed recovery decisions required');
 const inspected=inspect({directory,anchors,trust});
 assert.equal(inspected.snapshot_sha256,expected_snapshot_sha256,
  'Recovered snapshot differs from independently pinned original bytes');
 const payload=recoveryPayload({recovery_id,verified:inspected.verified,
  snapshot_sha256:inspected.snapshot_sha256,lock_present:lockState(directory)});
 const bytes=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]);
 const trusted=new Map(),pins=new Set();
 const historical=new Set(inspected.entries.flatMap(e=>[
  ...e.evidence.genesis.reviewers,...e.evidence.transitions.flatMap(t=>t.roster.reviewers),
  e.evidence.witness].map(x=>x.spki_sha256)));
 for(const w of independent_recovery_witnesses){
  assert.ok(w&&Object.getPrototypeOf(w)===Object.prototype,'Invalid recovery witness trust record');
  assert.match(w.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid recovery witness id');
  assert.ok(!trusted.has(w.id),'Duplicate recovery witness identity');
  assert.equal(typeof w.public_key_pem,'string','Missing recovery witness public key');
  const key=crypto.createPublicKey(w.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 recovery witness allowed');
  const pin=fingerprint(key);
  assert.equal(pin,w.spki_sha256,'Recovery witness key pin mismatch');
  assert.ok(!pins.has(pin),'Duplicate recovery witness keys');
  assert.ok(!historical.has(pin),'Recovery witness key overlaps historical reviewer/custodian');
  trusted.set(w.id,{key,pin});pins.add(pin);
 }
 const signedIds=new Set(),signedPins=new Set();
 for(const att of attestations){
  assert.ok(att&&Object.getPrototypeOf(att)===Object.prototype,'Invalid recovery witness signature');
  const witness=trusted.get(att.witness_id);
  assert.ok(witness,'Untrusted recovery witness');
  assert.ok(!signedIds.has(att.witness_id),'Duplicate recovery witness signer');
  assert.ok(!signedPins.has(witness.pin),'Duplicate recovery witness signing key');
  signedIds.add(att.witness_id);signedPins.add(witness.pin);
  assert.equal(att.spki_sha256,witness.pin,'Recovery attestation witness SPKI mismatch');
  assert.match(att.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid recovery signature encoding');
  const signature=Buffer.from(att.signature,'base64url');
  assert.equal(signature.length,64,'Noncanonical recovery signature length');
  assert.equal(signature.toString('base64url'),att.signature,'Noncanonical recovery signature');
  assert.ok(crypto.verify(null,bytes,witness.key,signature),'Invalid independent recovery signature');
 }
 return Object.freeze({...payload,decision_sha256:sha(canonical(payload)),
  witness_ids:Object.freeze([...signedIds].sort()),
  independent_signatures_verified:2});
}
module.exports={DOMAIN,recoveryPayload,lockState,verifyRecovery};
