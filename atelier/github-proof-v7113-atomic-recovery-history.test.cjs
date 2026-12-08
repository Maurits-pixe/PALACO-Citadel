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
const {GENESIS_SHA256:RECEIPT_GENESIS_SHA256,entryDigest:receiptEntryDigest}=require('./github-proof-v7109-review-receipt-ledger.cjs');
const {FILE,LOCK,inspect,commit}=require('./github-proof-v7110-atomic-ledger-store.cjs');
const {DOMAIN:RECOVERY_DOMAIN,recoveryPayload,verifyRecovery}=require('./github-proof-v7111-independent-recovery.cjs');
const {GENESIS_SHA256,entryDigest,verifyRecoveryHistory:verify}=require('./github-proof-v7112-recovery-decision-ledger.cjs');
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
 const entries=[{sequence:1,previous_sha256:RECEIPT_GENESIS_SHA256,evidence:evidence(a)}];
 entries.push({sequence:2,previous_sha256:receiptEntryDigest(entries[0]),evidence:evidence(b)});
 const anchors={genesis_sha256:RECEIPT_GENESIS_SHA256,head_sha256:receiptEntryDigest(entries[1]),
  floor_sequence:1,floor_sha256:receiptEntryDigest(entries[0])};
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
 anchors.head_sha256=receiptEntryDigest(entries[1]);
 return {entries,anchors,trusted_witness_spki_sha256,external_receipt_pins};
}
function scope(fn){
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7110-'));
 try{return fn(directory);}finally{fs.rmSync(directory,{recursive:true,force:true});}
}
function state(){
 const l=ledger(),trust={trusted_witness_spki_sha256:l.trusted_witness_spki_sha256,
  external_receipt_pins:l.external_receipt_pins};
 const first={...l.anchors,head_sha256:receiptEntryDigest(l.entries[0])};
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
function history(){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7112-'));
 const d1=path.join(root,'first'),d2=path.join(root,'second');
 fs.mkdirSync(d1);fs.mkdirSync(d2);
 try{
  const a=prepare(d1),b=prepare(d2,true);
  b.recovery_id='recovery-decision-00000002';
  const original=inspect({directory:d2,anchors:b.anchors,trust:b.trust});
  const payload=recoveryPayload({recovery_id:b.recovery_id,verified:original.verified,
   snapshot_sha256:original.snapshot_sha256,lock_present:true});
  const bytes=Buffer.concat([RECOVERY_DOMAIN,Buffer.from(canonical(payload))]);
  b.attestations=b.keys.map((k,i)=>({witness_id:b.independent_recovery_witnesses[i].id,
   spki_sha256:b.independent_recovery_witnesses[i].spki_sha256,
   signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
  const evidence=x=>({directory:x.directory,anchors:x.anchors,trust:x.trust,
   recovery_id:x.recovery_id,attestations:x.attestations,
   independent_recovery_witnesses:x.independent_recovery_witnesses,
   expected_snapshot_sha256:x.expected_snapshot_sha256});
  const entries=[{sequence:1,previous_sha256:GENESIS_SHA256,decision:evidence(a)}];
  entries.push({sequence:2,previous_sha256:entryDigest(entries[0]),decision:evidence(b)});
  const pins={genesis_sha256:GENESIS_SHA256,head_sha256:entryDigest(entries[1]),
   floor_sequence:1,floor_sha256:entryDigest(entries[0])};
  const external_decision_pins=Object.fromEntries([a,b].map(x=>
   [x.recovery_id,verifyRecovery(x).decision_sha256]));
  return {root,entries,pins,external_decision_pins,external_conflict_observations:[]};
 }catch(error){fs.rmSync(root,{recursive:true,force:true});throw error;}
}
function withHistory(fn){
 const v=history();
 try{return fn(v);}finally{fs.rmSync(v.root,{recursive:true,force:true});}
}
const {FILE:HISTORY_FILE,LOCK:HISTORY_LOCK,recover,commit:commitHistory}=require('./github-proof-v7113-atomic-recovery-history.cjs');
function storage(fn){
 return withHistory(v=>{
  const directory=path.join(v.root,'decision-store');fs.mkdirSync(directory);
  const first={...v.pins,head_sha256:entryDigest(v.entries[0])};
  const base={directory,external_decision_pins:v.external_decision_pins,
   external_conflict_observations:v.external_conflict_observations};
  return fn({...v,directory,first,base});
 });
}
test('v7.113 writes initial signed historical decision with fsync and independent recovery',()=>storage(v=>{
 const r=commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.equal(r.record_count,1);assert.equal(r.authorization,'DENY');
 assert.equal(recover({...v.base,pins:v.first,expected_snapshot_sha256:r.snapshot_sha256}).verified.record_count,1);
}));
test('v7.113 atomically appends exactly one signed recovery decision',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 const r=commitHistory({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first});
 assert.equal(r.record_count,2);assert.equal(recover({...v.base,pins:v.pins}).verified.record_count,2);
}));
test('v7.113 denies rollback to an older valid disk snapshot against latest independent pin',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recover({...v.base,pins:v.pins}),/latest head mismatch/);
}));
test('v7.113 refuses unpinned reinitialization of an existing history',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>commitHistory({...v.base,entries:v.entries,pins:v.pins}),/Previous independently pinned recovery head required/);
}));
test('v7.113 rejects changed historical prefix on next append',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 v.entries[0].decision.anchors.head_sha256='0'.repeat(64);
 assert.throws(()=>commitHistory({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first}),
  /Historical recovery prefix altered/);
}));
test('v7.113 refuses independent rollback floor substitution',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 v.pins.floor_sha256='f'.repeat(64);
 assert.throws(()=>commitHistory({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first}),
  /Historical recovery floor pin altered/);
}));
test('v7.113 recovery refuses corrupted persisted snapshot',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 fs.appendFileSync(path.join(v.directory,HISTORY_FILE),'corrupt');
 assert.throws(()=>recover({...v.base,pins:v.first}),/JSON|Noncanonical/);
}));
test('v7.113 recovery refuses missing independently pinned original decisions',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recover({...v.base,pins:v.first,external_decision_pins:{}}),
  /Missing original external decision pin/);
}));
test('v7.113 recovery refuses contradictory external signed decision observation',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recover({...v.base,pins:v.first,external_conflict_observations:[
  {recovery_id:'recovery-decision-00000001',decision_sha256:'0'.repeat(64)}]}),
  /Conflicting externally witnessed recovery decision/);
}));
test('v7.113 refuses occupied recovery writer lock and leaves it untouched',()=>storage(v=>{
 fs.writeFileSync(path.join(v.directory,HISTORY_LOCK),'previous interrupted transaction');
 assert.throws(()=>commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first}),/EEXIST/);
 assert.equal(fs.readFileSync(path.join(v.directory,HISTORY_LOCK),'utf8'),'previous interrupted transaction');
}));
test('v7.113 recovery ignores incomplete temp file but demands committed snapshot',()=>storage(v=>{
 fs.writeFileSync(path.join(v.directory,'.recovery-history-truncated.tmp'),'partial');
 assert.throws(()=>recover({...v.base,pins:v.first}),/Missing committed recovery history/);
}));
test('v7.113 refuses substituted independent snapshot digest',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recover({...v.base,pins:v.first,expected_snapshot_sha256:'0'.repeat(64)}),
 /Recovery history snapshot pin mismatch/);
}));
test('v7.113 refuses duplicated recovery ID at append and retains old snapshot',()=>storage(v=>{
 commitHistory({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 v.entries[1].decision.recovery_id=v.entries[0].decision.recovery_id;
 assert.throws(()=>commitHistory({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first}),
 /Recovery decision ID replay/);
 assert.equal(recover({...v.base,pins:v.first}).verified.record_count,1);
}));
test('v7.113 refuses symlink injection in committed recovery snapshot',()=>storage(v=>{
 fs.symlinkSync(path.join(v.directory,'untrusted.json'),path.join(v.directory,HISTORY_FILE));
 assert.throws(()=>recover({...v.base,pins:v.first}),/Missing committed recovery history|ELOOP|ENOENT/);
}));
