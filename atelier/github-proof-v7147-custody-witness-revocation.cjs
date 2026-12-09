'use strict';
// v7.147: signed logical-position revocations. No trusted clock or live freshness
// service. External latest head and rollback floor are mandatory trust inputs.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {originalPins}=require('./github-proof-v7145-dual-signed-recovery-archive.cjs');
const {GENESIS_SHA256:SUCCESSION_GENESIS,MAX_ENTRIES:MAX_POSITIONS,verifyCustodySuccession}=
 require('./github-proof-v7146-recovery-custody-succession.cjs');
const {MAX_ARCHIVE_BYTES}=require('./github-proof-v7144-portable-historical-recovery-archive.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-CUSTODY-WITNESS-REVOCATION-V7147\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const MAX_REVOCATIONS=32;
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function plain(o){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain revocation record required');}
function fields(o,keys){plain(o);assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected revocation fields');}
function payloadFor({sequence,previous_sha256,archive_sha256,target_spki_sha256,effective_position,prior_position_sha256,governance_pins}){
 assert.ok(Number.isSafeInteger(sequence)&&sequence>=1&&sequence<=MAX_REVOCATIONS,'Invalid revocation sequence');
 assert.ok(Number.isSafeInteger(effective_position)&&effective_position>=1&&effective_position<=MAX_POSITIONS+1,'Invalid effective succession position');
 assert.ok([previous_sha256,archive_sha256,target_spki_sha256,prior_position_sha256].every(isSha),'Invalid revocation digest');
 assert.ok(Array.isArray(governance_pins)&&governance_pins.length===2&&governance_pins.every(isSha)&&new Set(governance_pins).size===2,'Two distinct governance pins required');
 return {schema:'palaco.citadel.atelier.custody-witness-revocation/1',sequence,previous_sha256,
  archive_sha256,target_spki_sha256,effective_position,prior_position_sha256,
  governance_pins:[...governance_pins].sort(),action:'PERMANENT_REVOCATION',
  authorization:'DENY',release_approved:false,lock_clearance_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function entryDigest(entry){fields(entry,['payload','signatures']);return sha(DOMAIN+canonical(entry));}
function verifyRevokedCustodySuccession({bytes,trust,entries,pins,external_custody_anchors,external_observations,
 revocations,revocation_pins,governance_witnesses,external_governance_pins}){
 assert.ok(Buffer.isBuffer(bytes)&&Object.getPrototypeOf(bytes.buffer)===ArrayBuffer.prototype&&bytes.length>0&&bytes.length<=MAX_ARCHIVE_BYTES,'Bounded ordinary revocation archive required');
 const copy=Buffer.from(bytes);
 const succession=verifyCustodySuccession({bytes:copy,trust,entries,pins,external_custody_anchors,external_observations});
 assert.ok(Array.isArray(revocations)&&revocations.length<=MAX_REVOCATIONS,'Bounded revocation history required');
 fields(revocation_pins,['genesis_sha256','head_sha256','floor_sequence','floor_sha256']);
 assert.equal(revocation_pins.genesis_sha256,GENESIS_SHA256,'Independent revocation genesis mismatch');
 assert.ok(isSha(revocation_pins.head_sha256)&&isSha(revocation_pins.floor_sha256)&&Number.isSafeInteger(revocation_pins.floor_sequence)&&revocation_pins.floor_sequence>=0&&revocation_pins.floor_sequence<=MAX_REVOCATIONS,'Invalid independent revocation head/floor');
 if(revocation_pins.floor_sequence===0)assert.equal(revocation_pins.floor_sha256,GENESIS_SHA256,'Invalid revocation genesis floor');
 assert.ok(Array.isArray(external_governance_pins)&&external_governance_pins.length===2&&external_governance_pins.every(isSha)&&new Set(external_governance_pins).size===2,'Two distinct governance pins required');
 assert.ok(Array.isArray(governance_witnesses)&&governance_witnesses.length===2,'Two governance witnesses required');
 const archiveKeys=originalPins(copy),custodyKeys=new Set(entries.flatMap(e=>e.custody.witnesses.map(w=>w.spki_sha256)));
 const roster=new Map(),used=new Set();
 for(const w of governance_witnesses){
  fields(w,['id','public_key_pem','spki_sha256']);
  assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(w.id)&&!roster.has(w.id),'Invalid or duplicate governance identity');
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=1024&&w.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----'),'Bounded governance public key required');
  const key=crypto.createPublicKey(w.public_key_pem),pin=fingerprint(key);
  assert.equal(key.asymmetricKeyType,'ed25519','Ed25519 governance key required');
  assert.equal(w.spki_sha256,pin,'Governance SPKI mismatch');
  assert.ok(external_governance_pins.includes(pin)&&!used.has(pin),'Untrusted or repeated governance key');
  assert.ok(!archiveKeys.has(pin)&&!custodyKeys.has(pin),'Governance overlaps historical signer');
  used.add(pin);roster.set(w.id,{key,pin});
 }
 let head=GENESIS_SHA256,floorSeen=revocation_pins.floor_sequence===0,lastEffective=0;
 const revoked=new Map();
 for(let i=0;i<revocations.length;i++){
  const entry=revocations[i];fields(entry,['payload','signatures']);const p=entry.payload;plain(p);
  assert.ok(Number.isSafeInteger(p.effective_position)&&p.effective_position>=1&&p.effective_position<=entries.length+1,'Revocation position outside verified history');
  const prior=p.effective_position===1?SUCCESSION_GENESIS:succession.custodians[p.effective_position-2].entry_sha256;
  assert.deepEqual(p,payloadFor({sequence:i+1,previous_sha256:head,archive_sha256:succession.archive_sha256,
   target_spki_sha256:p.target_spki_sha256,effective_position:p.effective_position,prior_position_sha256:prior,
   governance_pins:external_governance_pins}),'Revocation payload differs from verified succession context');
  assert.ok(p.effective_position>=lastEffective,'Revocation effective position regression');
  assert.ok(!revoked.has(p.target_spki_sha256),'Permanent revocation already recorded');
  assert.ok(!used.has(p.target_spki_sha256),'Governance self-revocation requires separate protocol');
  assert.ok(Array.isArray(entry.signatures)&&entry.signatures.length===2,'Exactly two governance signatures required');
  const data=Buffer.concat([Buffer.from(DOMAIN),Buffer.from(canonical(p))]),seen=new Set();
  for(const s of entry.signatures){
   fields(s,['witness_id','spki_sha256','signature']);const w=roster.get(s.witness_id);
   assert.ok(w&&!seen.has(s.witness_id),'Untrusted or repeated governance signer');seen.add(s.witness_id);
   assert.equal(s.spki_sha256,w.pin,'Governance signature SPKI mismatch');
   assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid revocation signature encoding');
   const sig=Buffer.from(s.signature,'base64url');
   assert.ok(sig.length===64&&sig.toString('base64url')===s.signature,'Noncanonical revocation signature');
   assert.ok(crypto.verify(null,data,w.key,sig),'Invalid governance revocation signature');
  }
  head=entryDigest(entry);
  if(i+1===revocation_pins.floor_sequence){assert.equal(head,revocation_pins.floor_sha256,'Independent revocation rollback floor mismatch');floorSeen=true;}
  revoked.set(p.target_spki_sha256,p.effective_position);lastEffective=p.effective_position;
 }
 assert.ok(floorSeen,'Revocation history below independent rollback floor');
 assert.equal(head,revocation_pins.head_sha256,'Independent latest revocation head mismatch');
 for(let i=0;i<entries.length;i++){
  const e=entries[i],keys=[...e.custody.witnesses.map(w=>w.spki_sha256),
   ...e.incoming_signatures.map(s=>s.spki_sha256),...e.outgoing_signatures.map(s=>s.spki_sha256)];
  for(const key of keys)assert.ok(!revoked.has(key)||revoked.get(key)>i+1,'Revoked custody witness at effective succession position');
 }
 const next_position=entries.length+1;
 const blocked=entries.at(-1).custody.witnesses.map(w=>w.spki_sha256).filter(k=>revoked.has(k)&&revoked.get(k)<=next_position);
 return Object.freeze({...succession,schema:'palaco.citadel.atelier.verified-revocation-aware-custody-succession/1',
  revocation_head_sha256:head,revocation_floor_sequence:revocation_pins.floor_sequence,
  revocation_count:revocations.length,revoked_keys:Object.freeze([...revoked.keys()]),
  next_position,blocked_outgoing_keys:Object.freeze(blocked),
  next_handoff_blocked:blocked.length>0||entries.length===MAX_POSITIONS,
  live_revocation_freshness_verified:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
module.exports={DOMAIN,GENESIS_SHA256,MAX_REVOCATIONS,payloadFor,entryDigest,verifyRevokedCustodySuccession};
