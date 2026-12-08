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
const {GENESIS_SHA256,entryDigest}=require('./github-proof-v7112-recovery-decision-ledger.cjs');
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
const {DOMAIN,manifestFor,transferPayload,verifyTransfer}=require('./github-proof-v7115-portable-archive-transfer.cjs');
function portable(){
 const v=history();
 const snapshots=Object.create(null),receipt_trust_by_snapshot_sha256=Object.create(null);
 for(const entry of v.entries){
  const original=entry.decision;
  snapshots[original.expected_snapshot_sha256]=fs.readFileSync(path.join(original.directory,FILE),'utf8');
  receipt_trust_by_snapshot_sha256[original.expected_snapshot_sha256]=JSON.parse(JSON.stringify(original.trust));
 }
 const bundle={schema:'palaco.citadel.atelier.portable-recovery-history/1',
  entries:v.entries.map(original=>({original,lock_present:original.decision.recovery_id.endsWith('00000002')})),
  snapshots:{...snapshots}};
 const trust={pins:v.pins,external_decision_pins:v.external_decision_pins,
  external_conflict_observations:[],
  receipt_trust_by_snapshot_sha256:{...receipt_trust_by_snapshot_sha256},
  expected_archive_sha256:sha(JSON.stringify(bundle))};
 // Enforce a genuine offline test: original source directories and live locks
 // are gone before the verifier runs.
 fs.rmSync(path.join(v.root,'first'),{force:true,recursive:true});
 fs.rmSync(path.join(v.root,'second'),{force:true,recursive:true});
 return {root:v.root,bundle,trust};
}
function scoped(fn){const v=portable();try{return fn(v);}finally{fs.rmSync(v.root,{recursive:true,force:true});}}
const repin=v=>{v.trust.expected_archive_sha256=sha(JSON.stringify(v.bundle));};
function transferFixture(){
 const v=portable();
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const independent_custodians=keys.map((key,i)=>({
  id:'archive-custodian-'+(i+1),
  public_key_pem:key.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(key.publicKey)
 }));
 const manifest=manifestFor(v.bundle,v.trust);
 const transfer=transferPayload({transfer_id:'archive-transfer-00000001',manifest});
 const bytes=Buffer.concat([DOMAIN,Buffer.from(canonical(transfer))]);
 const receipts=keys.map((k,i)=>({custodian_id:independent_custodians[i].id,
  spki_sha256:independent_custodians[i].spki_sha256,
  signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
 return {...v,keys,manifest,transfer,receipts,independent_custodians,
  trusted_custodian_spki_sha256:independent_custodians.map(x=>x.spki_sha256),
  spent_transfer_ids:[],external_transfer_observations:[]};
}
function scopedTransfer(fn){
 const v=transferFixture();
 try{return fn(v);}finally{fs.rmSync(v.root,{recursive:true,force:true});}
}
const {GENESIS_SHA256:CUSTODY_GENESIS_SHA256,entryDigest:custodyEntryDigest,
 custodyProof,verifyTransferHistory:verifyCustody}=require('./github-proof-v7116-transfer-custody-ledger.cjs');
function historyFixture(){
 const a=transferFixture(),b=transferFixture();
 try{
  b.transfer=transferPayload({transfer_id:'archive-transfer-00000002',manifest:b.manifest});
  const signed=Buffer.concat([DOMAIN,Buffer.from(canonical(b.transfer))]);
  b.receipts=b.keys.map((k,i)=>({custodian_id:b.independent_custodians[i].id,
   spki_sha256:b.independent_custodians[i].spki_sha256,
   signature:crypto.sign(null,signed,k.privateKey).toString('base64url')}));
  function evidence(x){return {bundle:x.bundle,trust:x.trust,manifest:x.manifest,
   transfer:x.transfer,receipts:x.receipts,independent_custodians:x.independent_custodians,
   trusted_custodian_spki_sha256:x.trusted_custodian_spki_sha256};}
  const entries=[{sequence:1,previous_sha256:CUSTODY_GENESIS_SHA256,evidence:evidence(a)}];
  entries.push({sequence:2,previous_sha256:custodyEntryDigest(entries[0]),evidence:evidence(b)});
  const pins={genesis_sha256:CUSTODY_GENESIS_SHA256,
   head_sha256:custodyEntryDigest(entries[1]),floor_sequence:1,
   floor_sha256:custodyEntryDigest(entries[0])};
  const external_transfer_proof_pins=Object.fromEntries(entries.map(e=>[
   e.evidence.transfer.transfer_id,custodyProof(e.evidence)]));
  const independent_custodian_rosters=Object.fromEntries(entries.map(e=>[
   e.evidence.transfer.transfer_id,[...e.evidence.trusted_custodian_spki_sha256]]));
  return {entries,pins,external_transfer_proof_pins,independent_custodian_rosters,
   external_transfer_observations:[]};
 }finally{
  fs.rmSync(a.root,{recursive:true,force:true});
  fs.rmSync(b.root,{recursive:true,force:true});
 }
}
const {FILE:CUSTODY_FILE,LOCK:CUSTODY_LOCK,recover,commit:commitCustody}=require('./github-proof-v7117-atomic-transfer-custody.cjs');
function storage(fn){
 const v=historyFixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7117-'));
 const first={...v.pins,head_sha256:custodyEntryDigest(v.entries[0])};
 const base={directory,external_transfer_proof_pins:v.external_transfer_proof_pins,
  independent_custodian_rosters:v.independent_custodian_rosters,
  external_transfer_observations:v.external_transfer_observations};
 try{return fn({...v,directory,first,base});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
const {DOMAIN:CHECKPOINT_DOMAIN,payloadFor:checkpointPayload,verifyCheckpointHandoff:verifyCheckpoint}
 =require('./github-proof-v7118-signed-checkpoint-handoff.cjs');
function checkpointFixture(){
 const l=historyFixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7118-'));
 const pins={...l.pins,head_sha256:custodyEntryDigest(l.entries[0])};
 const base={directory,pins,external_transfer_proof_pins:l.external_transfer_proof_pins,
  independent_custodian_rosters:l.independent_custodian_rosters,
  external_transfer_observations:l.external_transfer_observations};
 commitCustody({...base,entries:l.entries.slice(0,1)});
 const stored=recover(base);
 const oldKeys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const newKeys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const roster=(keys,stem)=>keys.map((k,i)=>({id:stem+'-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 const previous_observers=roster(oldKeys,'checkpoint-old');
 const next_observers=roster(newKeys,'checkpoint-new');
 const external_previous_observer_pins=previous_observers.map(x=>x.spki_sha256);
 const external_next_observer_pins=next_observers.map(x=>x.spki_sha256);
 const previous_checkpoint=checkpointPayload({checkpoint_sequence:1,
  previous_checkpoint_sha256:'0'.repeat(64),head_sha256:pins.head_sha256,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  snapshot_sha256:stored.snapshot_sha256,observer_pins:external_previous_observer_pins});
 function sign(payload,keys,roster){
  const bytes=Buffer.concat([CHECKPOINT_DOMAIN,Buffer.from(canonical(payload))]);
  return keys.map((k,i)=>({observer_id:roster[i].id,spki_sha256:roster[i].spki_sha256,
   signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
 }
 const previous_signatures=sign(previous_checkpoint,oldKeys,previous_observers);
 const external_previous_checkpoint_sha256=sha(canonical({payload:previous_checkpoint,signatures:previous_signatures}));
 const next_checkpoint=checkpointPayload({checkpoint_sequence:2,
  previous_checkpoint_sha256:external_previous_checkpoint_sha256,head_sha256:pins.head_sha256,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  snapshot_sha256:stored.snapshot_sha256,observer_pins:external_next_observer_pins});
 const next_signatures=sign(next_checkpoint,newKeys,next_observers);
 const successor_approvals=sign(next_checkpoint,oldKeys,previous_observers);
 const external_next_checkpoint_sha256=sha(canonical({payload:next_checkpoint,signatures:next_signatures}));
 return {...base,previous_checkpoint,next_checkpoint,previous_observers,next_observers,
  previous_signatures,next_signatures,successor_approvals,
  external_previous_checkpoint_sha256,external_next_checkpoint_sha256,
  external_previous_observer_pins,external_next_observer_pins,
  external_checkpoint_observations:[]};
}
function scopedCheckpoint(fn){
 const v=checkpointFixture();
 try{return fn(v);}finally{fs.rmSync(v.directory,{recursive:true,force:true});}
}
test('v7.118 verifies old and new independent Ed25519 checkpoint quorums and old-quorum handoff',()=>scopedCheckpoint(v=>{
 const r=verifyCheckpoint(v);
 assert.equal(r.predecessor_signatures_verified,2);
 assert.equal(r.successor_signatures_verified,2);
 assert.equal(r.handoff_approvals_verified,2);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
}));
test('v7.118 rejects substituted historical checkpoint digest',()=>scopedCheckpoint(v=>{
 v.external_previous_checkpoint_sha256='0'.repeat(64);
 assert.throws(()=>verifyCheckpoint(v),/Previous checkpoint external digest mismatch/);
}));
test('v7.118 rejects substituted successor independent digest',()=>scopedCheckpoint(v=>{
 v.external_next_checkpoint_sha256='f'.repeat(64);
 assert.throws(()=>verifyCheckpoint(v),/Successor external checkpoint digest mismatch/);
}));
test('v7.118 rejects old checkpoint signature forgery',()=>scopedCheckpoint(v=>{
 v.previous_signatures[0].signature=v.previous_signatures[1].signature;
 assert.throws(()=>verifyCheckpoint(v),/Previous checkpoint external digest mismatch|Invalid independent checkpoint signature/);
}));
test('v7.118 rejects successor signature forgery',()=>scopedCheckpoint(v=>{
 v.next_signatures[0].signature=v.next_signatures[1].signature;
 v.external_next_checkpoint_sha256=sha(canonical({payload:v.next_checkpoint,signatures:v.next_signatures}));
 assert.throws(()=>verifyCheckpoint(v),/Invalid independent checkpoint signature/);
}));
test('v7.118 rejects forged old-quorum handoff approval',()=>scopedCheckpoint(v=>{
 v.successor_approvals[0].signature=v.successor_approvals[1].signature;
 assert.throws(()=>verifyCheckpoint(v),/Invalid independent checkpoint signature/);
}));
test('v7.118 requires exactly two independent successor signers',()=>scopedCheckpoint(v=>{
 v.next_signatures.pop();
 v.external_next_checkpoint_sha256=sha(canonical({payload:v.next_checkpoint,signatures:v.next_signatures}));
 assert.throws(()=>verifyCheckpoint(v),/Two signed checkpoint witnesses required/);
}));
test('v7.118 refuses duplicate old quorum handoff signer',()=>scopedCheckpoint(v=>{
 v.successor_approvals[1]={...v.successor_approvals[0]};
 assert.throws(()=>verifyCheckpoint(v),/Repeated checkpoint signer/);
}));
test('v7.118 rejects unpinned successor observer substitution',()=>scopedCheckpoint(v=>{
 const k=crypto.generateKeyPairSync('ed25519');
 v.next_observers[1].public_key_pem=k.publicKey.export({format:'pem',type:'spki'}).toString();
 v.next_observers[1].spki_sha256=fingerprint(k.publicKey);
 assert.throws(()=>verifyCheckpoint(v),/Observer key lacks independent pin/);
}));
test('v7.118 rejects duplicate new observer identity',()=>scopedCheckpoint(v=>{
 v.next_observers[1].id=v.next_observers[0].id;
 assert.throws(()=>verifyCheckpoint(v),/Duplicate observer identity/);
}));
test('v7.118 rejects stale successor sequence',()=>scopedCheckpoint(v=>{
 v.next_checkpoint.checkpoint_sequence=1;
 assert.throws(()=>verifyCheckpoint(v),/Checkpoint sequence must increment exactly once/);
}));
test('v7.118 rejects disconnected predecessor checkpoint',()=>scopedCheckpoint(v=>{
 v.next_checkpoint.previous_checkpoint_sha256='0'.repeat(64);
 assert.throws(()=>verifyCheckpoint(v),/Checkpoint handoff predecessor mismatch/);
}));
test('v7.118 rejects historical floor rewrite',()=>scopedCheckpoint(v=>{
 v.next_checkpoint.floor_sha256='0'.repeat(64);
 assert.throws(()=>verifyCheckpoint(v),/Signed checkpoint historical rollback floor changed/);
}));
test('v7.118 rejects stale successor custody head',()=>scopedCheckpoint(v=>{
 v.next_checkpoint.head_sha256='0'.repeat(64);
 assert.throws(()=>verifyCheckpoint(v),/Successor checkpoint custody head mismatch/);
}));
test('v7.118 rejects stale independently anchored snapshot',()=>scopedCheckpoint(v=>{
 v.next_checkpoint.snapshot_sha256='0'.repeat(64);
 assert.throws(()=>verifyCheckpoint(v),/Successor checkpoint stored snapshot hash mismatch/);
}));
test('v7.118 rejects conflicting independent successor checkpoint observation',()=>scopedCheckpoint(v=>{
 v.external_checkpoint_observations=[{checkpoint_sequence:2,checkpoint_sha256:'0'.repeat(64)}];
 assert.throws(()=>verifyCheckpoint(v),/Conflicting independent successor checkpoint observation/);
}));
test('v7.118 rejects conflicting independent predecessor checkpoint observation',()=>scopedCheckpoint(v=>{
 v.external_checkpoint_observations=[{checkpoint_sequence:1,checkpoint_sha256:'f'.repeat(64)}];
 assert.throws(()=>verifyCheckpoint(v),/Conflicting independent predecessor checkpoint observation/);
}));
test('v7.118 rejects manipulated underlying stored custody snapshot',()=>scopedCheckpoint(v=>{
 fs.appendFileSync(path.join(v.directory,CUSTODY_FILE),'tampered');
 assert.throws(()=>verifyCheckpoint(v),/JSON|Noncanonical/);
}));
