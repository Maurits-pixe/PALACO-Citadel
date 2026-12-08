'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,payloadFor,fingerprint,rosterDigest,DOMAIN:REVIEW_DOMAIN}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {DOMAIN:HISTORY_DOMAIN,transitionPayload}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
const {DOMAIN:RECEIPT_DOMAIN,receiptPayload}=require('./github-proof-v7108-signed-review-receipt.cjs');
const {verifyHistoryBoundQuorum}=require('./github-proof-v7107-history-bound-quorum.cjs');
const {GENESIS_SHA256,entryDigest,verifyLedger:verify}=require('./github-proof-v7109-review-receipt-ledger.cjs');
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

function ledger(){
 const a=fixture(),b=fixture();
 // Two separately generated, valid historical proofs and original signed receipts.
 const evidence=x=>({handoff:x.handoff,genesis:x.genesis,transitions:x.transitions,pins:x.pins,
  endorsements:x.endorsements,receipt:x.receipt,witness:x.witness});
 const entries=[{sequence:1,previous_sha256:GENESIS_SHA256,evidence:evidence(a)}];
 entries.push({sequence:2,previous_sha256:entryDigest(entries[0]),evidence:evidence(b)});
 const anchors={genesis_sha256:GENESIS_SHA256,head_sha256:entryDigest(entries[1]),
  floor_sequence:1,floor_sha256:entryDigest(entries[0])};
 const trusted_witness_spki_sha256=[a.witness.spki_sha256,b.witness.spki_sha256];
 const external_receipt_pins=Object.fromEntries([a,b].map(x=>
  [x.receipt.payload.receipt_id,sha(canonical(x.receipt))]));
 // fixtures use the same receipt ID: assign unique IDs and correctly resign second one
 const x=entries[1].evidence,receipt=x.receipt;
 receipt.payload.receipt_id='evidence-receipt-00000002';
 receipt.signature=crypto.sign(null,Buffer.concat([RECEIPT_DOMAIN,Buffer.from(canonical(receipt.payload))]),
  b.witnessKeys.privateKey).toString('base64url');
 delete external_receipt_pins['evidence-receipt-00000001'];
 external_receipt_pins[entries[0].evidence.receipt.payload.receipt_id]=sha(canonical(entries[0].evidence.receipt));
 external_receipt_pins[receipt.payload.receipt_id]=sha(canonical(receipt));
 anchors.head_sha256=entryDigest(entries[1]);
 return {entries,anchors,trusted_witness_spki_sha256,external_receipt_pins};
}
test('v7.109 verifies two original signed receipts, linked ledger head and historical floor under DENY',()=>{
 const r=verify(ledger());assert.equal(r.receipt_count,2);assert.equal(r.last_sequence,2);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
});
test('v7.109 refuses truncated recovery snapshot below independently pinned latest head',()=>{
 const l=ledger();l.entries.pop();assert.throws(()=>verify(l),/Historical head differs/);
});
test('v7.109 refuses historical predecessor rewrite',()=>{
 const l=ledger();l.entries[1].previous_sha256='0'.repeat(64);
 assert.throws(()=>verify(l),/Ledger predecessor mismatch/);
});
test('v7.109 refuses ordering swap or duplicate sequence',()=>{
 const l=ledger();l.entries[1].sequence=1;
 assert.throws(()=>verify(l),/Ledger gap, duplicate or reordered sequence/);
});
test('v7.109 refuses duplicate original receipt ID',()=>{
 const l=ledger();l.entries[1].evidence.receipt.payload.receipt_id=l.entries[0].evidence.receipt.payload.receipt_id;
 assert.throws(()=>verify(l),/Receipt ID replay/);
});
test('v7.109 refuses independent rollback floor mismatch',()=>{
 const l=ledger();l.anchors.floor_sha256='0'.repeat(64);
 assert.throws(()=>verify(l),/Independent rollback floor does not match/);
});
test('v7.109 refuses unobserved future rollback floor',()=>{
 const l=ledger();l.anchors.floor_sequence=3;
 assert.throws(()=>verify(l),/Ledger falls below independently pinned rollback floor/);
});
test('v7.109 refuses independent head fork',()=>{
 const l=ledger();l.anchors.head_sha256='0'.repeat(64);
 assert.throws(()=>verify(l),/Historical head differs/);
});
test('v7.109 refuses missing external receipt digest',()=>{
 const l=ledger();delete l.external_receipt_pins['evidence-receipt-00000002'];
 assert.throws(()=>verify(l),/Missing independent original receipt pin/);
});
test('v7.109 refuses altered externally pinned receipt digest',()=>{
 const l=ledger();l.external_receipt_pins['evidence-receipt-00000002']='f'.repeat(64);
 assert.throws(()=>verify(l),/externally pinned original bytes/);
});
test('v7.109 refuses forged signed receipt with matching external receipt hash',()=>{
 const l=ledger(),receipt=l.entries[1].evidence.receipt;
 receipt.signature='A'.repeat(86);
 l.external_receipt_pins[receipt.payload.receipt_id]=sha(canonical(receipt));
 assert.throws(()=>verify(l),/Invalid independent receipt signature/);
});
test('v7.109 refuses untrusted historical independent custodian',()=>{
 const l=ledger();l.trusted_witness_spki_sha256.pop();
 assert.throws(()=>verify(l),/Historical witness not in independently trusted roster/);
});
test('v7.109 refuses forged upstream review authorization',()=>{
 const l=ledger();l.entries[0].evidence.handoff.authorization='GO';
 assert.throws(()=>verify(l),/DENY/);
});
test('v7.109 refuses modified reviewer history or quorum evidence',()=>{
 const l=ledger();l.entries[0].evidence.transitions[1].previous_sha256='0'.repeat(64);
 assert.throws(()=>verify(l),/predecessor hash mismatch/);
});
test('v7.109 refuses unexpected unanchored ledger evidence fields',()=>{
 const l=ledger();l.entries[0].evidence.administrative_override='GO';
 assert.throws(()=>verify(l),/Unexpected entry evidence fields/);
});
test('v7.109 requires external anchors rather than trusting supplied ledger alone',()=>{
 const l=ledger();delete l.anchors.head_sha256;
 assert.throws(()=>verify(l),/Independent latest ledger head required/);
});
test('v7.109 rejects duplicate witness keys in independent trust roster',()=>{
 const l=ledger();l.trusted_witness_spki_sha256.push(l.trusted_witness_spki_sha256[0]);
 assert.throws(()=>verify(l),/Duplicate independent witness key pins/);
});
