'use strict';
// Portable, review-only attestation. Trust is supplied independently of the bundle.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const {verifyExcerpt,MAX_BYTES:MAX_EXCERPT}=require('./github-differential-attestation-v7202.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-DIFFERENTIAL-WITNESS-V7203\0',MAX_BYTES=128*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hash=(kind,o)=>sha(DOMAIN+kind+'\0'+JSON.stringify(o));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain witness record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected witness fields');}
function context(bytes,trust){
 exact(trust,['excerpt_pins','witness_roster_sha256','challenge','excluded_roles']);
 assert.ok(hex(trust.witness_roster_sha256)&&hex(trust.challenge),'Independent roster and challenge required');
 assert.ok(Array.isArray(trust.excluded_roles)&&trust.excluded_roles.length<=256,'Excluded role budget');
 const ids=new Set(),pins=new Set();
 for(const m of trust.excluded_roles){exact(m,['id','spki_sha256']);assert.ok(typeof m.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(m.id)&&hex(m.spki_sha256),'Invalid excluded role');assert.ok(!ids.has(m.id)&&!pins.has(m.spki_sha256),'Duplicate excluded role');ids.add(m.id);pins.add(m.spki_sha256);}
 return verifyExcerpt(bytes,trust.excerpt_pins);
}
function payloadFor({excerpt_bytes,witnesses,trust}){
 const r=context(excerpt_bytes,trust),roster=governanceDigest(witnesses);
 assert.equal(roster,trust.witness_roster_sha256,'Independent witness roster mismatch');
 for(const w of witnesses)for(const m of trust.excluded_roles)assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Witness overlaps excluded role');
 const p=trust.excerpt_pins;
 return {schema:'palaco.citadel.differential-witness/1',repository:p.repository,workflow_path:p.workflow_path,workflow_id:p.workflow_id,run_id:p.run_id,run_attempt:p.run_attempt,job_id:p.job_id,
 head_sha:p.head_sha,checkout_sha:p.checkout_sha,checkout_tree_sha:p.checkout_tree_sha,baseline_sha:p.baseline_sha,
 excerpt_sha256:p.excerpt_sha256,verified_report_sha256:hash('report',r),witness_roster_sha256:roster,
 excluded_roles_sha256:hash('excluded-roles',trust.excluded_roles),challenge:trust.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(witness,payload){
 exact(witness,['id','spki_sha256','public_key_pem']);
 assert.ok(typeof witness.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(witness.id)&&hex(witness.spki_sha256),'Invalid witness identity');
 return Buffer.from(DOMAIN+'witness\0'+witness.id+'\0'+witness.spki_sha256+'\0'+JSON.stringify(payload));
}
function receiptDigest(receipt){return hash('receipt',receipt);}
function verifyReceipt({excerpt_bytes,witnesses,receipt,trust}){
 const p=payloadFor({excerpt_bytes,witnesses,trust});
 exact(receipt,['payload','signatures']);assert.deepEqual(receipt.payload,p,'Witness payload mismatch');
 assert.ok(Array.isArray(receipt.signatures)&&receipt.signatures.length===2,'Two witness signatures required');
 for(let i=0;i<2;i++){
  const m=witnesses[i],s=receipt.signatures[i];exact(s,['id','spki_sha256','signature']);
  assert.equal(s.id,m.id,'Wrong witness identity');assert.equal(s.spki_sha256,m.spki_sha256,'Witness key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid witness signature');
  const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature,'Noncanonical witness signature');
  assert.ok(crypto.verify(null,messageFor(m,p),crypto.createPublicKey(m.public_key_pem),b),'Witness signature rejected');
 }
 return Object.freeze({schema:'palaco.citadel.verified-differential-witness/1',run_id:p.run_id,run_attempt:p.run_attempt,job_id:p.job_id,excerpt_sha256:p.excerpt_sha256,receipt_sha256:receiptDigest(receipt),witness_roster_sha256:p.witness_roster_sha256,
 signatures_verified:2,external_roster_binding_verified:true,excluded_role_binding_verified:true,challenge_binding_verified:true,challenge_freshness_verified:false,independent_organizations_verified:false,github_origin_cryptographically_verified:false,original_log_completeness_verified:false,external_anchor_persistence_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false});
}
function encodeBundle({excerpt_bytes,witnesses,receipt,trust}){
 verifyReceipt({excerpt_bytes,witnesses,receipt,trust});
 const bytes=Buffer.from(JSON.stringify({schema:'palaco.citadel.portable-differential-witness/1',excerpt:excerpt_bytes.toString('base64url'),witnesses,receipt})+'\n');
 assert.ok(bytes.length<=MAX_BYTES,'Bundle byte budget');return bytes;
}
function verifyBundle(bytes,anchors){
 exact(anchors,['trust','bundle_sha256','receipt_sha256']);
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=MAX_BYTES,'Bundle byte budget');
 assert.ok(hex(anchors.bundle_sha256)&&sha(bytes)===anchors.bundle_sha256,'Independent bundle digest mismatch');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),b=JSON.parse(text);
 assert.equal(JSON.stringify(b)+'\n',text,'Non-exact bundle encoding');exact(b,['schema','excerpt','witnesses','receipt']);
 assert.equal(b.schema,'palaco.citadel.portable-differential-witness/1');
 assert.ok(typeof b.excerpt==='string'&&b.excerpt.length<=Math.ceil(MAX_EXCERPT*4/3)&&/^[A-Za-z0-9_-]+$/.test(b.excerpt),'Invalid encoded excerpt');
 const excerpt_bytes=Buffer.from(b.excerpt,'base64url');assert.equal(excerpt_bytes.toString('base64url'),b.excerpt,'Noncanonical encoded excerpt');
 const r=verifyReceipt({excerpt_bytes,witnesses:b.witnesses,receipt:b.receipt,trust:anchors.trust});
 assert.ok(hex(anchors.receipt_sha256)&&r.receipt_sha256===anchors.receipt_sha256,'Independent receipt digest mismatch');
 return Object.freeze({...r,bundle_sha256:anchors.bundle_sha256,portable_bundle_verified:true});
}
module.exports=Object.freeze({MAX_BYTES,payloadFor,messageFor,receiptDigest,verifyReceipt,encodeBundle,verifyBundle});
