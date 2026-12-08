'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {DOMAIN:REVIEW_DOMAIN,canonical,payloadFor,fingerprint,rosterDigest}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {DOMAIN:HISTORY_DOMAIN,transitionPayload}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
const {verifyHistoryBoundQuorum:verify}=require('./github-proof-v7107-history-bound-quorum.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
function fixture(){
 const keys=new Map(['reviewer-a','reviewer-b','reviewer-c','reviewer-d'].map(id=>[id,crypto.generateKeyPairSync('ed25519')]));
 const rec=id=>({id,public_key_pem:keys.get(id).publicKey.export({format:'pem',type:'spki'}).toString(),spki_sha256:fingerprint(keys.get(id).publicKey),revoked:false});
 const genesis={revision:1,reviewers:['reviewer-a','reviewer-b','reviewer-c'].map(rec)};
 const second={revision:2,reviewers:genesis.reviewers.map(r=>({...r,revoked:r.id==='reviewer-b'}))};
 const latest={revision:3,reviewers:[...second.reviewers.map(r=>({...r})),rec('reviewer-d')]};
 function transition(previous,next,ids){
  const data={previous_sha256:rosterDigest(previous),revision:next.revision,roster:next};
  const bytes=Buffer.concat([HISTORY_DOMAIN,Buffer.from(canonical(transitionPayload(data)))]);
  return {...data,signatures:ids.map(id=>({reviewer_id:id,spki_sha256:fingerprint(keys.get(id).publicKey),signature:crypto.sign(null,bytes,keys.get(id).privateKey).toString('base64url')}))};
 }
 const transitions=[transition(genesis,second,['reviewer-a','reviewer-b']),transition(second,latest,['reviewer-a','reviewer-c'])];
 const pins={genesis_sha256:rosterDigest(genesis),head_sha256:rosterDigest(latest),floor_revision:2,floor_sha256:rosterDigest(second)};
 const handoff={schema:'palaco.citadel.atelier.review-only-proof-handoff/1',verified_original_case_count:167,evidence_purpose:'INDEPENDENT_REVIEW_ONLY',authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
 handoff.receipt_sha256=sha(JSON.stringify(handoff));
 function endorse(roster,ids){
  const payload=payloadFor(handoff,roster.revision);
  const bytes=Buffer.concat([Buffer.from(REVIEW_DOMAIN),Buffer.from(canonical(payload))]);
  return ids.map(id=>({reviewer_id:id,spki_sha256:fingerprint(keys.get(id).publicKey),signature:crypto.sign(null,bytes,keys.get(id).privateKey).toString('base64url')}));
 }
 return {handoff,genesis,transitions,pins,endorsements:endorse(latest,['reviewer-a','reviewer-d']),second,latest,keys,endorse,transition};
}
test('v7.107 accepts exact latest nonrevoked review quorum and retains DENY',()=>{
 const result=verify(fixture());assert.equal(result.quorum_verified_for_review_only,true);
 assert.equal(result.current_revision,3);assert.equal(result.verified_transitions,2);
 assert.deepEqual(result.reviewers,['reviewer-a','reviewer-d']);
 assert.equal(result.authorization,'DENY');assert.equal(result.release_approved,false);
});
test('v7.107 denies valid old-revision signatures against latest register',()=>{
 const f=fixture();f.endorsements=f.endorse(f.second,['reviewer-a','reviewer-c']);
 assert.throws(()=>verify(f),/Invalid review-only Ed25519 signature/);
});
test('v7.107 denies revoked reviewer even with authentic newest signatures',()=>{
 const f=fixture();f.endorsements=f.endorse(f.latest,['reviewer-a','reviewer-b']);
 assert.throws(()=>verify(f),/Revoked reviewer cannot endorse/);
});
test('v7.107 denies historical head rollback and missing trusted head',()=>{
 const f=fixture();f.transitions.pop();assert.throws(()=>verify(f),/Latest roster differs/);
 const g=fixture();delete g.pins.head_sha256;assert.throws(()=>verify(g),/Missing external genesis\/head/);
});
test('v7.107 denies forged historical succession signature despite valid quorum',()=>{
 const f=fixture();f.transitions[1].signatures[0].signature=f.transitions[0].signatures[0].signature;
 assert.throws(()=>verify(f),/Invalid historical reviewer transition signature/);
});
test('v7.107 denies mismatched historical rollback floor',()=>{
 const f=fixture();f.pins.floor_sha256='0'.repeat(64);
 assert.throws(()=>verify(f),/rollback floor digest not present/);
});
test('v7.107 denies duplicate latest quorum signer',()=>{
 const f=fixture();f.endorsements[1]={...f.endorsements[0]};
 assert.throws(()=>verify(f),/Duplicate reviewer endorsement/);
});
test('v7.107 denies reviewer keys swapped without externally reanchored history',()=>{
 const f=fixture();f.transitions[1].roster.reviewers[3].spki_sha256=f.transitions[1].roster.reviewers[0].spki_sha256;
 assert.throws(()=>verify(f),/Reviewer SPKI pin mismatch/);
});
test('v7.107 rejects forged GO authority',()=>{
 const f=fixture();f.handoff.authorization='GO';
 assert.throws(()=>verify(f),/DENY/);
});
test('v7.107 ignores caller-supplied substitute roster and anchor',()=>{
 const f=fixture();f.roster={revision:99,reviewers:[]};f.trusted_roster_sha256='0'.repeat(64);
 const result=verify(f);assert.equal(result.current_revision,3);assert.equal(result.head_sha256,f.pins.head_sha256);
});
