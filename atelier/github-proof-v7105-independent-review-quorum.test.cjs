'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {DOMAIN,canonical,payloadFor,verifyQuorum,fingerprint,rosterDigest}=require('./github-proof-v7105-independent-review-quorum.cjs');
const verify=input=>verifyQuorum({...input,trusted_roster_sha256:rosterDigest(input.roster)});
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function setup(){
 const handoff={
  schema:'palaco.citadel.atelier.review-only-proof-handoff/1',
  original_commit:'79ef712da2e5177f32abefa1f9cc9f557a7db077',
  original_job_id:146504866613,
  independent_audit_commit:'62b64d77a6319c01bb3d1c30633a65854b19a9c6',
  independent_audit_job_id:146705879604,
  original_source_sha256:'8d4d081d76a9d272698f450d4ec0e6af2f4d592f5f0d3690c023f62dc6ab93d3',
  independent_log_sha256:'c'.repeat(64),verified_original_case_count:167,
  evidence_purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',
  release_approved:false,go13:'DRAFT / HOLD / DENY'
 };
 handoff.receipt_sha256=sha(JSON.stringify(handoff));
 const pairs=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const roster={revision:1,reviewers:pairs.map((pair,i)=>({
  id:'reviewer-'+(i+1),public_key_pem:pair.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(pair.publicKey),revoked:false
 }))};
 const payload=payloadFor(handoff,roster.revision);
 const signed=Buffer.concat([Buffer.from(DOMAIN),Buffer.from(canonical(payload))]);
 const endorsements=pairs.map((pair,i)=>({
  reviewer_id:roster.reviewers[i].id,spki_sha256:roster.reviewers[i].spki_sha256,
  signature:crypto.sign(null,signed,pair.privateKey).toString('base64url')
 }));
 return {handoff,roster,endorsements,pairs};
}
test('v7.105 independent quorum valid only for review, never release',()=>{
 const r=verify(setup());
 assert.equal(r.quorum_verified_for_review_only,true);
 assert.equal(r.reviewer_count,2);assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
});
test('v7.105 refuses a missing or single endorsement',()=>{
 for(const endors of [[],[setup().endorsements[0]]]){
  const v=setup();assert.throws(()=>verify({...v,endorsements:endors}),/Exactly two/);
 }
});
test('v7.105 refuses duplicate signer identity and key reuse',()=>{
 const v=setup();
 assert.throws(()=>verify({...v,endorsements:[v.endorsements[0],v.endorsements[0]]}),/Duplicate reviewer endorsement/);
 const w=setup();w.roster.reviewers[1].public_key_pem=w.roster.reviewers[0].public_key_pem;
 w.roster.reviewers[1].spki_sha256=w.roster.reviewers[0].spki_sha256;
 assert.throws(()=>verify(w),/Duplicate reviewer public keys/);
});
test('v7.105 refuses revoked reviewer even when signature is authentic',()=>{
 const v=setup();v.roster.reviewers[1].revoked=true;
 assert.throws(()=>verify(v),/Revoked reviewer/);
});
test('v7.105 refuses forged or rotated unsigned key and altered signature',()=>{
 const v=setup();v.endorsements[0].signature=v.endorsements[1].signature;
 assert.throws(()=>verify(v),/Invalid review-only Ed25519 signature/);
 const w=setup();w.roster.reviewers[0].spki_sha256='0'.repeat(64);
 assert.throws(()=>verify(w),/SPKI pin mismatch/);
});
test('v7.105 refuses altered handoff receipt and forged GO authority',()=>{
 const v=setup();v.handoff.original_job_id=42;
 assert.throws(()=>verify(v),/Modified review-only receipt/);
 const w=setup();w.handoff.authorization='GO';
 assert.throws(()=>verify(w),/DENY/);
});
test('v7.105 refuses stale roster revision and swapped endorsement context',()=>{
 const v=setup();v.roster.revision=2;
 assert.throws(()=>verify(v),/Invalid review-only Ed25519 signature/);
 const w=setup();[w.endorsements[0].reviewer_id,w.endorsements[1].reviewer_id]=
  [w.endorsements[1].reviewer_id,w.endorsements[0].reviewer_id];
 assert.throws(()=>verify(w),/signature key mismatch/);
});
test('v7.105 refuses untrusted identity and noncanonical signature encoding',()=>{
 const v=setup();v.endorsements[0].reviewer_id='untrusted-reviewer';
 assert.throws(()=>verify(v),/Untrusted reviewer identity/);
 const w=setup();w.endorsements[0].signature=w.endorsements[0].signature.slice(0,-1)+'=';
 assert.throws(()=>verify(w),/Invalid Ed25519 signature encoding/);
});
test('v7.105 refuses non-Ed25519 reviewer certificates',()=>{
 const v=setup(),other=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 v.roster.reviewers[0].public_key_pem=other.publicKey.export({format:'pem',type:'spki'}).toString();
 assert.throws(()=>verify(v),/Only Ed25519 reviewer keys allowed/);
});
test('v7.105 refuses untrusted roster or missing explicit revocation flag',()=>{
 const v=setup();v.roster.reviewers[0].revoked=undefined;
 assert.throws(()=>verify(v),/Missing explicit revocation status|Undefined canonical field/);
 assert.throws(()=>verify({...setup(),roster:null}),/Trusted external roster required/);
});

test('v7.105 denies substituted reviewer roster when trusted external anchor is unchanged',()=>{
 const v=setup(),trusted_roster_sha256=rosterDigest(v.roster);
 v.roster.reviewers[0].revoked=true;
 assert.throws(()=>verifyQuorum({...v,trusted_roster_sha256}),/Reviewer roster differs from externally pinned trust root/);
});
test('v7.105 denies missing independent reviewer roster anchor',()=>{
 const v=setup();
 assert.throws(()=>verifyQuorum(v),/Missing externally pinned reviewer roster hash/);
});
