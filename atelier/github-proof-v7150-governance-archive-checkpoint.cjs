'use strict';
// v7.150 — exact bundle checkpoint, independently anchored prior publication.
// No network publication, trusted clock or proof of globally latest state.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {originalPins}=require('./github-proof-v7145-dual-signed-recovery-archive.cjs');
const {HEADER,FRAME_BYTES,MAX_BUNDLE_BYTES,verifyPortableRevocationArchive}=
 require('./github-proof-v7149-portable-revocation-archive.cjs');
const {GENESIS_SHA256:REVOCATION_GENESIS}=require('./github-proof-v7147-custody-witness-revocation.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-GOVERNANCE-ARCHIVE-CHECKPOINT-V7150\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
function fields(o,keys){
 assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain checkpoint record required');
 assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected checkpoint fields');
}
function twoPins(pins){
 assert.ok(Array.isArray(pins)&&pins.length===2&&pins.every(isSha)&&new Set(pins).size===2,'Two distinct checkpoint witness pins required');
 return [...pins].sort();
}
function payloadFor({checkpoint_id,sequence,previous_checkpoint_sha256,verified,witness_pins}){
 assert.ok(isId(checkpoint_id),'Invalid checkpoint ID');
 assert.ok(Number.isSafeInteger(sequence)&&sequence>=1,'Invalid checkpoint sequence');
 assert.ok(isSha(previous_checkpoint_sha256),'Invalid previous checkpoint digest');
 assert.equal(verified.authorization,'DENY');assert.equal(verified.release_approved,false);
 assert.equal(verified.lock_clearance_approved,false);
 return {schema:'palaco.citadel.atelier.governance-archive-checkpoint/1',
  checkpoint_id,sequence,previous_checkpoint_sha256,bundle_sha256:verified.bundle_sha256,
  bundle_byte_count:verified.bundle_byte_count,archive_sha256:verified.archive_sha256,
  succession_sha256:verified.succession_sha256,revocation_snapshot_sha256:verified.revocation_snapshot_sha256,
  succession_head_sha256:verified.succession_head_sha256,revocation_head_sha256:verified.revocation_head_sha256,
  custody_count:verified.custody_count,revocation_count:verified.revocation_count,
  next_handoff_blocked:verified.next_handoff_blocked,witness_pins:twoPins(witness_pins),
  purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',release_approved:false,
  lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function verifyPrior(prior,verified,trust,sequence){
 if(sequence===1){
  assert.equal(prior,null,'Genesis checkpoint requires null predecessor');
  return GENESIS_SHA256;
 }
 fields(prior,['sequence','checkpoint_sha256','archive_sha256','custody_count','revocation_count',
  'succession_head_sha256','revocation_head_sha256']);
 assert.equal(prior.sequence,sequence-1,'Independent predecessor sequence mismatch');
 assert.ok([prior.checkpoint_sha256,prior.archive_sha256,prior.succession_head_sha256,prior.revocation_head_sha256].every(isSha),'Invalid independent predecessor digests');
 assert.notEqual(prior.checkpoint_sha256,GENESIS_SHA256,'Non-genesis predecessor required');
 assert.equal(prior.archive_sha256,verified.archive_sha256,'Checkpoint archive identity changed');
 assert.ok(Number.isSafeInteger(prior.custody_count)&&prior.custody_count>=1&&prior.custody_count<=verified.custody_count,'Custody history rollback');
 assert.ok(Number.isSafeInteger(prior.revocation_count)&&prior.revocation_count>=0&&prior.revocation_count<=verified.revocation_count,'Revocation history rollback');
 if(prior.revocation_count===0)assert.equal(prior.revocation_head_sha256,REVOCATION_GENESIS,'Invalid prior revocation genesis');
 // The already verified v7.149 floors prove prefix continuity, not merely counts.
 assert.equal(trust.succession_pins.floor_sequence,prior.custody_count,'Previous custody count must be the verified floor');
 assert.equal(trust.succession_pins.floor_sha256,prior.succession_head_sha256,'Previous custody head must be the verified floor');
 assert.equal(trust.revocation_pins.floor_sequence,prior.revocation_count,'Previous revocation count must be the verified floor');
 assert.equal(trust.revocation_pins.floor_sha256,prior.revocation_head_sha256,'Previous revocation head must be the verified floor');
 return prior.checkpoint_sha256;
}
function historicalKeys(copy,trust){
 const a=copy.readUInt32BE(Buffer.byteLength(HEADER)),b=copy.readUInt32BE(Buffer.byteLength(HEADER)+4);
 const archive=copy.subarray(FRAME_BYTES,FRAME_BYTES+a);
 const succession=JSON.parse(copy.subarray(FRAME_BYTES+a,FRAME_BYTES+a+b).toString('utf8'));
 const pins=originalPins(archive);
 for(const entry of succession)for(const w of entry.custody.witnesses)pins.add(w.spki_sha256);
 for(const pin of trust.external_governance_pins)pins.add(pin);
 return pins;
}
function verifyGovernanceCheckpoint({bytes,trust,payload,witnesses,attestations,
 external_checkpoint_id,external_sequence,external_prior,external_witness_pins,
 external_checkpoint_sha256,spent_ids,external_observations}){
 assert.ok(Buffer.isBuffer(bytes)&&Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype&&bytes.length>0&&bytes.length<=MAX_BUNDLE_BYTES,'Bounded ordinary checkpoint bundle required');
 const copy=Buffer.from(bytes),verified=verifyPortableRevocationArchive({bytes:copy,trust});
 const pins=twoPins(external_witness_pins);
 assert.ok(Number.isSafeInteger(external_sequence)&&external_sequence>=1,'Independent checkpoint sequence required');
 const previous_checkpoint_sha256=verifyPrior(external_prior,verified,trust,external_sequence);
 assert.deepEqual(payload,payloadFor({checkpoint_id:external_checkpoint_id,sequence:external_sequence,
  previous_checkpoint_sha256,verified,witness_pins:pins}),'Checkpoint payload differs from independently verified bundle');
 assert.ok(Array.isArray(spent_ids)&&spent_ids.length<=100000&&spent_ids.every(isId),'Bounded independent checkpoint spent IDs required');
 assert.ok(!spent_ids.includes(payload.checkpoint_id),'Checkpoint ID replay');
 assert.ok(Array.isArray(witnesses)&&witnesses.length===2&&Array.isArray(attestations)&&attestations.length===2,'Exactly two checkpoint witnesses and signatures required');
 const historical=historicalKeys(copy,trust),roster=new Map(),used=new Set();
 for(const w of witnesses){
  fields(w,['id','public_key_pem','spki_sha256']);
  assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(w.id)&&!roster.has(w.id),'Invalid or duplicate checkpoint witness ID');
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=1024&&w.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----'),'Bounded checkpoint public key required');
  const key=crypto.createPublicKey(w.public_key_pem),pin=fingerprint(key);
  assert.equal(key.asymmetricKeyType,'ed25519','Ed25519 checkpoint witness required');
  assert.equal(w.spki_sha256,pin,'Checkpoint witness SPKI mismatch');
  assert.ok(pins.includes(pin)&&!used.has(pin),'Untrusted or repeated checkpoint key');
  assert.ok(!historical.has(pin),'Checkpoint key overlaps historical or governance signer');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 const data=Buffer.concat([Buffer.from(DOMAIN),Buffer.from(canonical(payload))]),signed=new Set();
 for(const a of attestations){
  fields(a,['witness_id','spki_sha256','signature']);const w=roster.get(a.witness_id);
  assert.ok(w&&!signed.has(a.witness_id),'Untrusted or repeated checkpoint signer');signed.add(a.witness_id);
  assert.equal(a.spki_sha256,w.pin,'Checkpoint signature SPKI mismatch');
  assert.ok(typeof a.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(a.signature),'Invalid checkpoint signature encoding');
  const sig=Buffer.from(a.signature,'base64url');
  assert.ok(sig.length===64&&sig.toString('base64url')===a.signature,'Noncanonical checkpoint signature');
  assert.ok(crypto.verify(null,data,w.key,sig),'Invalid checkpoint signature');
 }
 const digest=sha(canonical({payload,attestations}));
 assert.ok(isSha(external_checkpoint_sha256)&&digest===external_checkpoint_sha256,'Independent checkpoint digest mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded checkpoint observations required');
 const byId=new Map(),bySeq=new Map();
 for(const o of external_observations){
  fields(o,['checkpoint_id','sequence','checkpoint_sha256']);
  assert.ok(isId(o.checkpoint_id)&&Number.isSafeInteger(o.sequence)&&o.sequence>=1&&isSha(o.checkpoint_sha256),'Invalid external checkpoint observation');
  const identity=canonical(o);
  assert.ok(!byId.has(o.checkpoint_id)||byId.get(o.checkpoint_id)===identity,'Checkpoint ID split view');
  assert.ok(!bySeq.has(o.sequence)||bySeq.get(o.sequence)===identity,'Checkpoint sequence split view');
  byId.set(o.checkpoint_id,identity);bySeq.set(o.sequence,identity);
  if(external_prior&&o.sequence===external_prior.sequence)
   assert.equal(o.checkpoint_sha256,external_prior.checkpoint_sha256,'Conflicting independent predecessor observation');
 }
 const current=canonical({checkpoint_id:payload.checkpoint_id,sequence:payload.sequence,checkpoint_sha256:digest});
 assert.ok(!byId.has(payload.checkpoint_id)||byId.get(payload.checkpoint_id)===current,'Conflicting external checkpoint ID observation');
 assert.ok(!bySeq.has(payload.sequence)||bySeq.get(payload.sequence)===current,'Conflicting external checkpoint sequence observation');
 return Object.freeze({...payload,schema:'palaco.citadel.atelier.verified-governance-archive-checkpoint/1',
  witness_pins:Object.freeze([...pins]),checkpoint_sha256:digest,independent_witnesses_verified:2,
  historical_predecessor_anchored:external_sequence>1,live_publication_verified:false,
  live_revocation_freshness_verified:false,physical_delivery_verified:false,review_only_verified:true});
}
module.exports={DOMAIN,GENESIS_SHA256,payloadFor,verifyGovernanceCheckpoint};
