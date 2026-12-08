'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {canonical,payloadFor,fingerprint,rosterDigest,DOMAIN:REVIEW_DOMAIN}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {DOMAIN:HISTORY_DOMAIN,transitionPayload}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
const {DOMAIN:RECEIPT_DOMAIN,receiptPayload}=require('./github-proof-v7108-signed-review-receipt.cjs');
const {verifyHistoryBoundQuorum}=require('./github-proof-v7107-history-bound-quorum.cjs');
const {GENESIS_SHA256,entryDigest}=require('./github-proof-v7109-review-receipt-ledger.cjs');
const {FILE,LOCK,inspect,commit}=require('./github-proof-v7110-atomic-ledger-store.cjs');
const {DOMAIN:RECOVERY_DOMAIN,recoveryPayload,verifyRecovery}=require('./github-proof-v7111-independent-recovery.cjs');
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
function scope(fn){
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7110-'));
 try{return fn(directory);}finally{fs.rmSync(directory,{recursive:true,force:true});}
}
function state(){
 const l=ledger(),trust={trusted_witness_spki_sha256:l.trusted_witness_spki_sha256,
  external_receipt_pins:l.external_receipt_pins};
 const first={...l.anchors,head_sha256:entryDigest(l.entries[0])};
 return {l,trust,first};
}
function prepare(directory,locked=false){
 const {l,trust,first}=state();
 commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 if(locked)fs.writeFileSync(path.join(directory,LOCK),'unresolved crash');
 const original=inspect({directory,anchors:first,trust});
 const recovery_id='recovery-decision-00000001';
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const independent_recovery_witnesses=keys.map((k,i)=>({id:'recovery-witness-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 const payload=recoveryPayload({recovery_id,verified:original.verified,
  snapshot_sha256:original.snapshot_sha256,lock_present:locked});
 const bytes=Buffer.concat([RECOVERY_DOMAIN,Buffer.from(canonical(payload))]);
 const attestations=keys.map((k,i)=>({witness_id:independent_recovery_witnesses[i].id,
  spki_sha256:independent_recovery_witnesses[i].spki_sha256,
  signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
 return {directory,anchors:first,trust,recovery_id,attestations,independent_recovery_witnesses,
  spent_recovery_ids:[],expected_snapshot_sha256:original.snapshot_sha256,keys};
}
test('v7.111 verifies independent recovery dual-signature under DENY',()=>scope(directory=>{
 const f=prepare(directory),v=verifyRecovery(f);
 assert.equal(v.decision,'VERIFIED_REVIEW_ONLY');assert.equal(v.independent_signatures_verified,2);
 assert.equal(v.authorization,'DENY');assert.equal(v.release_approved,false);
}));
test('v7.111 verifies crash lock as HOLD without automatically removing it',()=>scope(directory=>{
 const f=prepare(directory,true),v=verifyRecovery(f);
 assert.equal(v.decision,'HOLD_LOCKED_MANUAL_REVIEW');
 assert.equal(fs.existsSync(path.join(directory,LOCK)),true);
}));
test('v7.111 refuses recovery ID replay',()=>scope(directory=>{
 const f=prepare(directory);f.spent_recovery_ids=[f.recovery_id];
 assert.throws(()=>verifyRecovery(f),/Previously spent recovery decision ID/);
}));
test('v7.111 refuses missing externally pinned recovered snapshot',()=>scope(directory=>{
 const f=prepare(directory);delete f.expected_snapshot_sha256;
 assert.throws(()=>verifyRecovery(f),/Missing independently pinned snapshot digest/);
}));
test('v7.111 refuses conflicting independently pinned snapshot digest',()=>scope(directory=>{
 const f=prepare(directory);f.expected_snapshot_sha256='0'.repeat(64);
 assert.throws(()=>verifyRecovery(f),/Recovered snapshot differs/);
}));
test('v7.111 denies previously signed recovery after lock status changed',()=>scope(directory=>{
 const f=prepare(directory);
 fs.writeFileSync(path.join(directory,LOCK),'crash lock');
 assert.throws(()=>verifyRecovery(f),/Invalid independent recovery signature/);
}));
test('v7.111 refuses altered recovery attestation',()=>scope(directory=>{
 const f=prepare(directory);f.attestations[1].signature=f.attestations[0].signature;
 assert.throws(()=>verifyRecovery(f),/Invalid independent recovery signature/);
}));
test('v7.111 refuses duplicate independent witness signer',()=>scope(directory=>{
 const f=prepare(directory);f.attestations[1]={...f.attestations[0]};
 assert.throws(()=>verifyRecovery(f),/Duplicate recovery witness signer/);
}));
test('v7.111 refuses witness identity or key replacement',()=>scope(directory=>{
 const f=prepare(directory),k=crypto.generateKeyPairSync('ed25519');
 f.independent_recovery_witnesses[1].public_key_pem=k.publicKey.export({format:'pem',type:'spki'}).toString();
 assert.throws(()=>verifyRecovery(f),/Recovery witness key pin mismatch/);
}));
test('v7.111 refuses historical reviewer/custodian key masquerading as recovery witness',()=>scope(directory=>{
 const f=prepare(directory);
 const custodian=f.trust.trusted_witness_spki_sha256[0];
 f.independent_recovery_witnesses[0].spki_sha256=custodian;
 assert.throws(()=>verifyRecovery(f),/Recovery witness key pin mismatch/);
}));
test('v7.111 refuses locally corrupted recovered snapshot even with original attestations',()=>scope(directory=>{
 const f=prepare(directory);fs.appendFileSync(path.join(directory,FILE),'tamper');
 assert.throws(()=>verifyRecovery(f),/JSON|Noncanonical/);
}));
test('v7.111 refuses stale independently pinned ledger head',()=>scope(directory=>{
 const f=prepare(directory);f.anchors.head_sha256='0'.repeat(64);
 assert.throws(()=>verifyRecovery(f),/Historical head differs/);
}));
test('v7.111 refuses malformed external spent registry',()=>scope(directory=>{
 const f=prepare(directory);f.spent_recovery_ids=null;
 assert.throws(()=>verifyRecovery(f),/Independent spent recovery ID registry required/);
}));
test('v7.111 refuses missing recovery witness quorum',()=>scope(directory=>{
 const f=prepare(directory);f.attestations.pop();
 assert.throws(()=>verifyRecovery(f),/Exactly two independent signed recovery decisions required/);
}));
