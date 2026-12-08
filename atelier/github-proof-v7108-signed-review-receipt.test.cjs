'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,payloadFor,fingerprint,rosterDigest,DOMAIN:REVIEW_DOMAIN}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {DOMAIN:HISTORY_DOMAIN,transitionPayload}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
const {DOMAIN:RECEIPT_DOMAIN,receiptPayload,verifySignedReviewReceipt:verify}=require('./github-proof-v7108-signed-review-receipt.cjs');
const {verifyHistoryBoundQuorum}=require('./github-proof-v7107-history-bound-quorum.cjs');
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
 const signed=Buffer.concat([Buffer.from(REVIEW_DOMAIN),Buffer.from(canonical(payloadFor(handoff,latest.revision)))]);
 const endorsements=['reviewer-a','reviewer-d'].map(id=>({reviewer_id:id,spki_sha256:fingerprint(keys.get(id).publicKey),signature:crypto.sign(null,signed,keys.get(id).privateKey).toString('base64url')}));
 const witnessKeys=crypto.generateKeyPairSync('ed25519');
 const witness={id:'independent-custodian',public_key_pem:witnessKeys.publicKey.export({format:'pem',type:'spki'}).toString(),spki_sha256:fingerprint(witnessKeys.publicKey)};
 const quorum=verifyHistoryBoundQuorum({handoff,genesis,transitions,pins,endorsements});
 const payload=receiptPayload({receipt_id:'evidence-receipt-00000001',quorum,endorsements,witness_id:witness.id});
 const receipt={payload,signature:crypto.sign(null,Buffer.concat([RECEIPT_DOMAIN,Buffer.from(canonical(payload))]),witnessKeys.privateKey).toString('base64url')};
 return {handoff,genesis,transitions,pins,endorsements,receipt,witness,
  trusted_witness_spki_sha256:witness.spki_sha256,trusted_receipt_sha256:sha(canonical(receipt)),
  spent_receipt_ids:[],conflicting_receipt_heads:[],witnessKeys};
}
test('v7.108 accepts exact independently signed and externally pinned original review receipt, never GO',()=>{
 const r=verify(fixture());assert.equal(r.review_only_verified,true);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.roster_revision,3);
});
test('v7.108 refuses receipt ID already spent in independent replay registry',()=>{
 const f=fixture();f.spent_receipt_ids=[f.receipt.payload.receipt_id];
 assert.throws(()=>verify(f),/Previously spent receipt ID replay/);
});
test('v7.108 refuses contradictory externally observed roster head',()=>{
 const f=fixture();f.conflicting_receipt_heads=['0'.repeat(64)];
 assert.throws(()=>verify(f),/Conflicting externally observed reviewer head/);
});
test('v7.108 refuses mutated review receipt bytes against external pin',()=>{
 const f=fixture();f.receipt.signature='A'.repeat(86);
 assert.throws(()=>verify(f),/externally pinned original bytes/);
});
test('v7.108 refuses forged custodian signature even if attacker supplies matching digest',()=>{
 const f=fixture();f.receipt.signature='A'.repeat(86);f.trusted_receipt_sha256=sha(canonical(f.receipt));
 assert.throws(()=>verify(f),/Invalid independent receipt signature/);
});
test('v7.108 refuses independent witness key silently substituted',()=>{
 const f=fixture();const k=crypto.generateKeyPairSync('ed25519');
 f.witness.public_key_pem=k.publicKey.export({format:'pem',type:'spki'}).toString();
 f.witness.spki_sha256=fingerprint(k.publicKey);
 assert.throws(()=>verify(f),/Witness differs from independent external trust pin/);
});
test('v7.108 refuses witness key reused from historical reviewer',()=>{
 const f=fixture(),reviewer=f.genesis.reviewers[0];f.witness.public_key_pem=reviewer.public_key_pem;
 f.witness.spki_sha256=reviewer.spki_sha256;f.trusted_witness_spki_sha256=reviewer.spki_sha256;
 assert.throws(()=>verify(f),/Witness key reused by a historical reviewer/);
});
test('v7.108 refuses stale, altered roster head even if signed receipt was originally valid',()=>{
 const f=fixture();f.transitions.pop();
 assert.throws(()=>verify(f),/Latest roster differs/);
});
test('v7.108 refuses revoked reviewer endorsement despite valid independent receipt',()=>{
 const f=fixture();f.endorsements[1].reviewer_id='reviewer-b';f.endorsements[1].spki_sha256=f.genesis.reviewers[1].spki_sha256;
 assert.throws(()=>verify(f),/Revoked reviewer cannot endorse/);
});
test('v7.108 denies tampering with signer endorsement bytes',()=>{
 const f=fixture();f.endorsements[0].signature=f.endorsements[1].signature;
 assert.throws(()=>verify(f),/Invalid review-only Ed25519 signature/);
});
test('v7.108 denies forged GO authority in upstream handoff',()=>{
 const f=fixture();f.handoff.authorization='GO';
 assert.throws(()=>verify(f),/DENY/);
});
test('v7.108 refuses missing external witness, receipt or spent ID trust inputs',()=>{
 const a=fixture();delete a.trusted_witness_spki_sha256;assert.throws(()=>verify(a),/Missing external witness key pin/);
 const b=fixture();delete b.trusted_receipt_sha256;assert.throws(()=>verify(b),/Missing external receipt digest pin/);
 const c=fixture();delete c.spent_receipt_ids;assert.throws(()=>verify(c),/External spent-ID snapshot required/);
});
test('v7.108 denies mismatched signed history, quorum or receipt payload',()=>{
 const f=fixture();f.receipt.payload.roster_revision=2;
 assert.throws(()=>verify(f),/Signed receipt does not bind exact latest reviewer quorum/);
});
test('v7.108 refuses duplicate fields and invalid canonical ID',()=>{
 const f=fixture();f.receipt.extra='GO';
 assert.throws(()=>verify(f),/Unexpected receipt fields/);
 const g=fixture();g.receipt.payload.receipt_id='x';
 assert.throws(()=>verify(g),/Invalid independent receipt ID/);
});
