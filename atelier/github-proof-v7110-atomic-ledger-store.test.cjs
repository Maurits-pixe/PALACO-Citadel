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
test('v7.110 initial fsync/rename snapshot and independent recovery stay HOLD/DENY',()=>scope(directory=>{
 const {l,trust,first}=state();
 const r=commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 assert.equal(r.last_sequence,1);assert.equal(r.authorization,'DENY');
 assert.equal(inspect({directory,anchors:first,trust}).verified.last_sequence,1);
}));
test('v7.110 atomically appends exactly one original signed receipt',()=>scope(directory=>{
 const {l,trust,first}=state();
 commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 const result=commit({directory,entries:l.entries,anchors:l.anchors,previous_anchors:first,trust});
 assert.equal(result.last_sequence,2);
 assert.equal(inspect({directory,anchors:l.anchors,trust}).verified.receipt_count,2);
}));
test('v7.110 recovery refuses externally pinned rollback snapshot',()=>scope(directory=>{
 const {l,trust,first}=state();
 commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 assert.throws(()=>inspect({directory,anchors:l.anchors,trust}),/Historical head differs/);
}));
test('v7.110 denies unsanctioned second initial snapshot',()=>scope(directory=>{
 const {l,trust,first}=state();commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 assert.throws(()=>commit({directory,entries:l.entries,anchors:l.anchors,trust}),/previously published anchors required/);
}));
test('v7.110 denies replaced historical prefix even with newly pinned head',()=>scope(directory=>{
 const {l,trust,first}=state();commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 l.entries[0].evidence.handoff.authorization='GO';
 assert.throws(()=>commit({directory,entries:l.entries,anchors:l.anchors,previous_anchors:first,trust}),/Historical snapshot prefix changed/);
}));
test('v7.110 prevents concurrent writer while lock exists',()=>scope(directory=>{
 const {l,trust,first}=state();fs.writeFileSync(path.join(directory,LOCK),'unresolved crash');
 assert.throws(()=>commit({directory,entries:l.entries.slice(0,1),anchors:first,trust}),/EEXIST/);
 assert.equal(fs.readFileSync(path.join(directory,LOCK),'utf8'),'unresolved crash');
}));
test('v7.110 rejects uncommitted crash-temp-only state',()=>scope(directory=>{
 const {l,trust,first}=state();fs.writeFileSync(path.join(directory,'.review-receipts-stale.tmp'),'partial');
 assert.throws(()=>inspect({directory,anchors:first,trust}),/Missing committed snapshot/);
}));
test('v7.110 disregards leftover crash temp when valid committed snapshot survives',()=>scope(directory=>{
 const {l,trust,first}=state();commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 fs.writeFileSync(path.join(directory,'.review-receipts-stale.tmp'),'truncated');
 assert.equal(inspect({directory,anchors:first,trust}).verified.last_sequence,1);
}));
test('v7.110 recovery rejects corrupted snapshot bytes',()=>scope(directory=>{
 const {l,trust,first}=state();commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 fs.appendFileSync(path.join(directory,FILE),'forged');
 assert.throws(()=>inspect({directory,anchors:first,trust}),/JSON|Noncanonical/);
}));
test('v7.110 rejects missing outside trust rather than relying on local file',()=>scope(directory=>{
 const {l,trust,first}=state();commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 assert.throws(()=>inspect({directory,anchors:first}),/Independent trust input required/);
}));
test('v7.110 rejects replayed receipt ID upon append',()=>scope(directory=>{
 const {l,trust,first}=state();commit({directory,entries:l.entries.slice(0,1),anchors:first,trust});
 l.entries[1].evidence.receipt.payload.receipt_id=l.entries[0].evidence.receipt.payload.receipt_id;
 assert.throws(()=>commit({directory,entries:l.entries,anchors:l.anchors,previous_anchors:first,trust}),/Receipt ID replay/);
 assert.equal(inspect({directory,anchors:first,trust}).verified.last_sequence,1);
}));
test('v7.110 detects symlink snapshot injection on recovery',()=>scope(directory=>{
 const {l,trust,first}=state();
 fs.symlinkSync(path.join(directory,'untrusted.json'),path.join(directory,FILE));
 assert.throws(()=>inspect({directory,anchors:first,trust}),/ELOOP|ENOENT|Invalid|EACCES|Missing committed snapshot/);
}));
test('v7.110 refuses unbounded or multiple-entry initial write',()=>scope(directory=>{
 const {l,trust,first}=state();
 assert.throws(()=>commit({directory,entries:l.entries,anchors:l.anchors,trust}),/exactly one entry/);
}));
