'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,rosterDigest,fingerprint,payloadFor,
 DOMAIN:REVIEW_DOMAIN}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {DOMAIN:HISTORY_DOMAIN,transitionPayload}=
 require('./github-proof-v7106-reviewer-history-continuity.cjs');
const {verifyHistoricalQuorum}=require('./github-proof-v7107-historical-quorum-binding.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function setup(){
 const keys=new Map(['reviewer-a','reviewer-b','reviewer-c']
  .map(id=>[id,crypto.generateKeyPairSync('ed25519')]));
 const rec=id=>({id,public_key_pem:keys.get(id).publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(keys.get(id).publicKey),revoked:false});
 const genesis={revision:1,reviewers:['reviewer-a','reviewer-b','reviewer-c'].map(rec)};
 const next={revision:2,reviewers:genesis.reviewers.map(r=>({...r,revoked:r.id==='reviewer-b'}))};
 const prior=rosterDigest(genesis),head=rosterDigest(next);
 const transition={previous_sha256:prior,revision:2,roster:next};
 const historyBytes=Buffer.concat([HISTORY_DOMAIN,Buffer.from(canonical(transitionPayload(transition)))]);
 transition.signatures=['reviewer-a','reviewer-b'].map(id=>({
  reviewer_id:id,spki_sha256:fingerprint(keys.get(id).publicKey),
  signature:crypto.sign(null,historyBytes,keys.get(id).privateKey).toString('base64url')
 }));
 const body={
  schema:'palaco.citadel.atelier.review-only-proof-handoff/1',
  original_commit:'79ef712da2e5177f32abefa1f9cc9f557a7db077',
  original_job_id:146504866613,
  independent_audit_commit:'62b64d77a6319c01bb3d1c30633a65854b19a9c6',
  independent_audit_job_id:146705879604,
  original_source_sha256:'8d4d081d76a9d272698f450d4ec0e6af2f4d592f5f0d3690c023f62dc6ab93d3',
  independent_log_sha256:'d'.repeat(64),verified_original_case_count:167,
  evidence_purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',
  release_approved:false,go13:'DRAFT / HOLD / DENY'
 };
 const handoff={...body,receipt_sha256:sha(JSON.stringify(body))};
 function signEndorsement(roster,id){
  const payload=payloadFor(handoff,roster.revision);
  const bytes=Buffer.concat([Buffer.from(REVIEW_DOMAIN),Buffer.from(canonical(payload))]);
  return {reviewer_id:id,spki_sha256:fingerprint(keys.get(id).publicKey),
   signature:crypto.sign(null,bytes,keys.get(id).privateKey).toString('base64url')};
 }
 const endorsements=['reviewer-a','reviewer-c'].map(id=>signEndorsement(next,id));
 const pins={genesis_sha256:prior,head_sha256:head,
  floor_revision:2,floor_sha256:head};
 return {
  handoff,genesis,transitions:[transition],pins,endorsements,
  expected_latest_revision:2,expected_latest_sha256:head,
  signEndorsement,keys,next
 };
}
test('v7.107 requires latest historically verified nonrevoked review quorum under DENY',()=>{
 const r=verifyHistoricalQuorum(setup());
 assert.equal(r.trusted_latest_roster_revision,2);
 assert.equal(r.verified_historical_transition_count,1);
 assert.deepEqual(r.verified_independent_reviewers,['reviewer-a','reviewer-c']);
 assert.equal(r.purpose,'REVIEW_ONLY');assert.equal(r.authorization,'DENY');
 assert.equal(r.release_approved,false);
});
test('v7.107 refuses two signatures from old roster, including now-revoked signer',()=>{
 const v=setup();v.endorsements=['reviewer-a','reviewer-b'].map(id=>v.signEndorsement(v.genesis,id));
 assert.throws(()=>verifyHistoricalQuorum(v),/Invalid review-only Ed25519 signature|Revoked reviewer/);
});
test('v7.107 rejects revoked signer despite correctly signed latest revision payload',()=>{
 const v=setup();v.endorsements[1]=v.signEndorsement(v.next,'reviewer-b');
 assert.throws(()=>verifyHistoricalQuorum(v),/Revoked reviewer cannot endorse/);
});
test('v7.107 rejects stale historical roster when independent latest commitment stays current',()=>{
 const v=setup();v.transitions=[];
 assert.throws(()=>verifyHistoricalQuorum(v),/Latest roster differs|below external rollback floor/);
});
test('v7.107 refuses independent latest revision rollback and head substitution',()=>{
 const v=setup();v.expected_latest_revision=1;
 assert.throws(()=>verifyHistoricalQuorum(v),/not the committed latest revision/);
 const w=setup();w.expected_latest_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistoricalQuorum(w),/Historical head conflicts/);
});
test('v7.107 refuses revised head and floor anchors without historical proof',()=>{
 const v=setup();v.pins.head_sha256='0'.repeat(64);v.expected_latest_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistoricalQuorum(v),/Latest roster differs/);
 const w=setup();w.pins.floor_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistoricalQuorum(w),/rollback floor digest not present/);
});
test('v7.107 refuses altered signed transition or swapped predecessor signature',()=>{
 const v=setup();v.transitions[0].roster.reviewers[0].revoked=true;
 assert.throws(()=>verifyHistoricalQuorum(v),/Latest roster differs|Invalid historical reviewer transition signature/);
 const w=setup();w.transitions[0].signatures[1].signature=w.transitions[0].signatures[0].signature;
 assert.throws(()=>verifyHistoricalQuorum(w),/Invalid historical reviewer transition signature/);
});
test('v7.107 refuses forged GO receipt and altered review proof binding',()=>{
 const v=setup();v.handoff.authorization='GO';
 assert.throws(()=>verifyHistoricalQuorum(v),/DENY/);
 const w=setup();w.handoff.receipt_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistoricalQuorum(w),/Modified review-only receipt/);
});
test('v7.107 refuses absent latest commitments and missing external trust anchors',()=>{
 const v=setup();delete v.expected_latest_sha256;
 assert.throws(()=>verifyHistoricalQuorum(v),/Missing independent latest roster hash commitment/);
 const w=setup();delete w.pins;
 assert.throws(()=>verifyHistoricalQuorum(w),/Missing independent history pins/);
});
test('v7.107 refuses duplicate latest signer identity and forged Ed25519 review',()=>{
 const v=setup();v.endorsements[1]={...v.endorsements[0]};
 assert.throws(()=>verifyHistoricalQuorum(v),/Duplicate reviewer endorsement/);
 const w=setup();w.endorsements[1].signature=w.endorsements[0].signature;
 assert.throws(()=>verifyHistoricalQuorum(w),/Invalid review-only Ed25519 signature/);
});
