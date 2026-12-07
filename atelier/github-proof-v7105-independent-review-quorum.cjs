'use strict';
// v7.105 — review-only independent Ed25519 reviewer quorum.
// An attestation NEVER creates merge, root, custody, issuance or deployment authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const DOMAIN='PALACO-CITADEL-ATELIER-REVIEW-ONLY-V7105\0';
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const fingerprint=key=>hash((key?.type==='public'?key:crypto.createPublicKey(key)).export({format:'der',type:'spki'}));
function canonical(value){
 if(value===null||typeof value==='boolean'||typeof value==='string')return JSON.stringify(value);
 if(typeof value==='number'){assert.ok(Number.isSafeInteger(value),'Noninteger canonical number');return JSON.stringify(value);}
 if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
 assert.ok(value&&typeof value==='object'&&Object.getPrototypeOf(value)===Object.prototype,'Nonplain canonical value');
 const keys=Object.keys(value).sort();
 for(const key of keys)assert.notEqual(value[key],undefined,'Undefined canonical field');
 return '{'+keys.map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';
}
function payloadFor(handoff,revision){
 assert.ok(handoff&&typeof handoff==='object','Handoff missing');
 assert.equal(handoff.schema,'palaco.citadel.atelier.review-only-proof-handoff/1','Wrong handoff schema');
 assert.equal(handoff.evidence_purpose,'INDEPENDENT_REVIEW_ONLY');
 assert.equal(handoff.authorization,'DENY');
 assert.equal(handoff.release_approved,false);
 assert.equal(handoff.go13,'DRAFT / HOLD / DENY');
 assert.equal(handoff.verified_original_case_count,167);
 assert.match(handoff.receipt_sha256,/^[a-f0-9]{64}$/,'Invalid review-only receipt digest');
 const {receipt_sha256,...body}=handoff;
 assert.equal(hash(JSON.stringify(body)),handoff.receipt_sha256,'Modified review-only receipt contents');
 assert.ok(Number.isSafeInteger(revision)&&revision>=1,'Invalid reviewer roster revision');
 return Object.freeze({schema:'palaco.citadel.atelier.independent-review-endorsement/1',
  review_receipt_sha256:handoff.receipt_sha256,roster_revision:revision,
  purpose:'REVIEW_ONLY',authorization:'DENY',release_approved:false});
}
function verifyQuorum({handoff,roster,endorsements,trusted_roster_sha256}){
 assert.ok(roster&&Object.getPrototypeOf(roster)===Object.prototype,'Trusted external roster required');
 assert.ok(Number.isSafeInteger(roster.revision)&&roster.revision>=1,'Invalid external roster revision');
 assert.match(trusted_roster_sha256||'',/^[a-f0-9]{64}$/,'Missing externally pinned reviewer roster hash');
 assert.equal(hash(canonical(roster)),trusted_roster_sha256,'Reviewer roster differs from externally pinned trust root');
 assert.ok(Array.isArray(roster.reviewers)&&roster.reviewers.length>=2&&roster.reviewers.length<=64,
  'At least two independently provisioned reviewers required');
 assert.ok(Array.isArray(endorsements)&&endorsements.length===2,'Exactly two independent review endorsements required');
 const records=new Map(),keyHashes=new Set();
 for(const entry of roster.reviewers){
  assert.ok(entry&&typeof entry==='object','Invalid reviewer record');
  assert.match(entry.id||'',/^[a-zA-Z0-9_-]{3,80}$/,'Invalid reviewer identity');
  assert.ok(!records.has(entry.id),'Duplicate roster identity');
  assert.ok(typeof entry.public_key_pem==='string','Missing independent Ed25519 public key');
  const key=crypto.createPublicKey(entry.public_key_pem);
  assert.equal(key.asymmetricKeyType,'ed25519','Only Ed25519 reviewer keys allowed');
  const spki=fingerprint(key);
  assert.equal(spki,entry.spki_sha256,'Reviewer SPKI pin mismatch');
  assert.ok(!keyHashes.has(spki),'Duplicate reviewer public keys');
  keyHashes.add(spki);
  assert.equal(typeof entry.revoked,'boolean','Missing explicit revocation status');
  records.set(entry.id,{...entry,key,spki});
 }
 const payload=payloadFor(handoff,roster.revision);
 const signed=Buffer.concat([Buffer.from(DOMAIN,'utf8'),Buffer.from(canonical(payload),'utf8')]);
 const ids=new Set(),signerKeys=new Set();
 for(const endorsement of endorsements){
  assert.ok(endorsement&&typeof endorsement==='object','Missing endorsement');
  const id=endorsement.reviewer_id;
  assert.ok(!ids.has(id),'Duplicate reviewer endorsement');
  ids.add(id);
  const reviewer=records.get(id);
  assert.ok(reviewer,'Untrusted reviewer identity');
  assert.equal(reviewer.revoked,false,'Revoked reviewer cannot endorse');
  assert.ok(!signerKeys.has(reviewer.spki),'Reviewer keys must be independent');
  signerKeys.add(reviewer.spki);
  assert.equal(endorsement.spki_sha256,reviewer.spki,'Reviewer signature key mismatch');
  assert.match(endorsement.signature||'',/^[A-Za-z0-9_-]{86}$/,'Invalid Ed25519 signature encoding');
  const signature=Buffer.from(endorsement.signature,'base64url');
  assert.equal(signature.length,64,'Noncanonical Ed25519 signature length');
  assert.equal(signature.toString('base64url'),endorsement.signature,'Noncanonical Ed25519 encoding');
  assert.ok(crypto.verify(null,signed,reviewer.key,signature),'Invalid review-only Ed25519 signature');
 }
 return Object.freeze({schema:'palaco.citadel.atelier.independent-review-quorum/1',
  review_receipt_sha256:handoff.receipt_sha256,
  roster_revision:roster.revision,reviewer_count:2,
  reviewers:[...ids].sort(),
  signed_payload_sha256:hash(signed),
  quorum_verified_for_review_only:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,canonical,payloadFor,verifyQuorum,fingerprint,rosterDigest:roster=>hash(canonical(roster))};
