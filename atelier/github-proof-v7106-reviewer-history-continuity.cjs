'use strict';
// v7.106 — immutable reviewer history with externally pinned genesis, head and floor.
// Historical verification is REVIEW_ONLY; a successful result never grants GO authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint,rosterDigest}=require('./github-proof-v7105-independent-review-quorum.cjs');
const DOMAIN=Buffer.from('PALACO-CITADEL-ATELIER-REVIEWER-ROSTER-TRANSITION-V7106\0');
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
const isSha=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
function checkedRoster(roster){
 assert.ok(roster&&Object.getPrototypeOf(roster)===Object.prototype,'Plain reviewer roster required');
 assert.ok(Number.isSafeInteger(roster.revision)&&roster.revision>0,'Invalid roster revision');
 assert.ok(Array.isArray(roster.reviewers)&&roster.reviewers.length>=2&&roster.reviewers.length<=64,
  'Reviewer roster must contain two to 64 identities');
 const identities=new Set(),keys=new Set();
 for(const reviewer of roster.reviewers){
  assert.ok(reviewer&&Object.getPrototypeOf(reviewer)===Object.prototype,'Invalid reviewer record');
  assert.match(reviewer.id||'',/^[A-Za-z0-9_-]{3,80}$/,'Invalid reviewer identity');
  assert.ok(!identities.has(reviewer.id),'Duplicate reviewer identity');
  identities.add(reviewer.id);
  assert.equal(typeof reviewer.revoked,'boolean','Missing explicit revocation flag');
  assert.equal(typeof reviewer.public_key_pem,'string','Missing public key');
  const publicKey=crypto.createPublicKey(reviewer.public_key_pem);
  assert.equal(publicKey.asymmetricKeyType,'ed25519','Only Ed25519 reviewers allowed');
  const pin=fingerprint(publicKey);
  assert.equal(pin,reviewer.spki_sha256,'Reviewer SPKI pin mismatch');
  assert.ok(!keys.has(pin),'Duplicate reviewer key in roster');
  keys.add(pin);
 }
 const sorted=[...identities].sort();
 assert.deepEqual(roster.reviewers.map(r=>r.id),sorted,'Roster identity ordering must be canonical');
 return rosterDigest(roster);
}
function transitionPayload({previous_sha256,revision,roster}){
 assert.ok(isSha(previous_sha256),'Missing exact predecessor roster hash');
 assert.equal(roster.revision,revision,'Roster revision mismatch');
 return {schema:'palaco.citadel.atelier.reviewer-roster-transition/1',
  previous_sha256,revision,roster,scope:'REVIEW_ONLY',
  authorization:'DENY',release_approved:false};
}
function verifyHistory({genesis,transitions,pins}){
 assert.ok(pins&&Object.getPrototypeOf(pins)===Object.prototype,'Externally trusted pins required');
 assert.ok(isSha(pins.genesis_sha256)&&isSha(pins.head_sha256),
  'Missing external genesis/head SHA-256 anchors');
 assert.ok(Number.isSafeInteger(pins.floor_revision)&&pins.floor_revision>=1,
  'Invalid anti-rollback minimum revision');
 assert.ok(isSha(pins.floor_sha256),'Missing independent pinned rollback floor digest');
 assert.ok(Array.isArray(transitions)&&transitions.length<=128,
  'Unbounded historical reviewer transitions');
 let current=genesis,currentHash=checkedRoster(genesis);
 assert.equal(currentHash,pins.genesis_sha256,'Genesis reviewer history differs from external anchor');
 const historical=new Set([currentHash]);
 const changes=[];
 for(const item of transitions){
  assert.ok(item&&Object.getPrototypeOf(item)===Object.prototype,'Malformed historical transition');
  assert.ok(Number.isSafeInteger(item.revision)&&item.revision===current.revision+1,
   'Reviewer roster revision gap or rollback');
  assert.equal(item.previous_sha256,currentHash,'Reviewer roster predecessor hash mismatch');
  const successor=item.roster;
  const successorHash=checkedRoster(successor);
  assert.equal(successor.revision,item.revision,'Successor revision mismatch');
  assert.ok(!historical.has(successorHash),'Repeated historical roster state');
  const oldIds=new Map(current.reviewers.map(r=>[r.id,r]));
  const nextIds=new Map(successor.reviewers.map(r=>[r.id,r]));
  for(const [id,old] of oldIds){
   const next=nextIds.get(id);
   assert.ok(next,'Historical reviewer identity cannot disappear');
   assert.equal(next.spki_sha256,old.spki_sha256,'Reviewer identity public key substitution');
   assert.equal(next.public_key_pem,old.public_key_pem,'Reviewer PEM encoding substitution');
   assert.ok(!old.revoked||next.revoked,'Revoked reviewer cannot be reinstated');
  }
  assert.ok(Array.isArray(item.signatures)&&item.signatures.length===2,
   'Exactly two independent predecessor signatures required');
  const bytes=Buffer.concat([DOMAIN,Buffer.from(canonical(transitionPayload(item)))]);
  const seen=new Set(),seenKeys=new Set();
  for(const signature of item.signatures){
   assert.ok(signature&&Object.getPrototypeOf(signature)===Object.prototype,
    'Invalid reviewer transition witness');
   const signer=oldIds.get(signature.reviewer_id);
   assert.ok(signer,'Signer not in predecessor roster');
   assert.equal(signer.revoked,false,'Revoked historical signer');
   assert.ok(!seen.has(signer.id),'Duplicated historical signer');
   assert.ok(!seenKeys.has(signer.spki_sha256),'Duplicated historical signing key');
   seen.add(signer.id);seenKeys.add(signer.spki_sha256);
   assert.equal(signature.spki_sha256,signer.spki_sha256,'Witness signing key pin mismatch');
   assert.match(signature.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid Ed25519 signature encoding');
   const decoded=Buffer.from(signature.signature,'base64url');
   assert.equal(decoded.length,64,'Noncanonical Ed25519 signature length');
   assert.equal(decoded.toString('base64url'),signature.signature,'Noncanonical witness signature');
   assert.ok(crypto.verify(null,bytes,crypto.createPublicKey(signer.public_key_pem),decoded),
    'Invalid historical reviewer transition signature');
  }
  changes.push({revision:successor.revision,previous_sha256:currentHash,head_sha256:successorHash});
  current=successor;currentHash=successorHash;historical.add(currentHash);
 }
 assert.equal(currentHash,pins.head_sha256,'Latest roster differs from external head anchor');
 assert.ok(current.revision>=pins.floor_revision,'Reviewer roster below external rollback floor');
 let floorMatched=false;
 if(genesis.revision===pins.floor_revision&&pins.genesis_sha256===pins.floor_sha256)floorMatched=true;
 if(changes.some(c=>c.revision===pins.floor_revision&&c.head_sha256===pins.floor_sha256))floorMatched=true;
 assert.ok(floorMatched,'External historical rollback floor digest not present');
 return Object.freeze({
  schema:'palaco.citadel.atelier.verified-reviewer-history/1',
  genesis_sha256:pins.genesis_sha256,head_sha256:currentHash,
  floor_revision:pins.floor_revision,floor_sha256:pins.floor_sha256,
  verified_transitions:changes.length,current_revision:current.revision,
  roster:current,history_sha256:sha(canonical(changes)),
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'
 });
}
module.exports={DOMAIN,checkedRoster,transitionPayload,verifyHistory};
