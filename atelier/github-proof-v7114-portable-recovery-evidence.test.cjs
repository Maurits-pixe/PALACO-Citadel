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
const {verifyPortableHistory}=require('./github-proof-v7114-portable-recovery-evidence.cjs');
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
test('v7.114 revalidates two historical signed decisions after source folders and locks are deleted',()=>scoped(v=>{
 const r=verifyPortableHistory(v);
 assert.equal(r.portable_review_only_verified,true);
 assert.equal(r.record_count,2);assert.equal(r.authorization,'DENY');
 assert.deepEqual(r.records.map(x=>x.disposition),['VERIFIED_REVIEW_ONLY','HOLD_LOCKED_MANUAL_REVIEW']);
}));
test('v7.114 refuses missing independent exact archive pin',()=>scoped(v=>{
 delete v.trust.expected_archive_sha256;
 assert.throws(()=>verifyPortableHistory(v),/Missing external exact portable archive pin/);
}));
test('v7.114 rejects archive byte manipulation without repinning',()=>scoped(v=>{
 v.bundle.entries[0].original.sequence=7;
 assert.throws(()=>verifyPortableHistory(v),/Portable archive differs from external digest/);
}));
test('v7.114 rejects changed signed historical lock disposition even with repinned archive',()=>scoped(v=>{
 v.bundle.entries[1].lock_present=false;repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Invalid independently signed portable recovery decision/);
}));
test('v7.114 rejects missing portable original signed receipt snapshot',()=>scoped(v=>{
 delete v.bundle.snapshots[v.bundle.entries[0].original.decision.expected_snapshot_sha256];repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Missing original snapshot bytes/);
}));
test('v7.114 refuses original snapshot tampering even if entire archive repinned',()=>scoped(v=>{
 const key=v.bundle.entries[0].original.decision.expected_snapshot_sha256;
 v.bundle.snapshots[key]+=' ';repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Portable snapshot original SHA-256 mismatch/);
}));
test('v7.114 refuses absent independent per-snapshot receipt trust',()=>scoped(v=>{
 const key=v.bundle.entries[0].original.decision.expected_snapshot_sha256;
 delete v.trust.receipt_trust_by_snapshot_sha256[key];
 assert.throws(()=>verifyPortableHistory(v),/Missing independent per-snapshot receipt trust/);
}));
test('v7.114 refuses changed signer trust in archived original record',()=>scoped(v=>{
 v.bundle.entries[0].original.decision.trust.trusted_witness_spki_sha256=['f'.repeat(64)];repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Historical original receipt trust differs/);
}));
test('v7.114 refuses forged independent recovery decision pin',()=>scoped(v=>{
 v.trust.external_decision_pins['recovery-decision-00000001']='0'.repeat(64);
 assert.throws(()=>verifyPortableHistory(v),/External original recovery decision pin mismatch/);
}));
test('v7.114 refuses contradicted out-of-band recovery observations',()=>scoped(v=>{
 v.trust.external_conflict_observations=[{recovery_id:'recovery-decision-00000001',decision_sha256:'0'.repeat(64)}];
 assert.throws(()=>verifyPortableHistory(v),/Independent conflicting recovery observation/);
}));
test('v7.114 refuses old history head against current independently pinned head',()=>scoped(v=>{
 v.bundle.entries.pop();repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Independent latest recovery history head mismatch|Unreferenced original snapshot/);
}));
test('v7.114 refuses a forged historical predecessor even with repinned archive',()=>scoped(v=>{
 v.bundle.entries[1].original.previous_sha256='0'.repeat(64);repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Portable predecessor history mismatch/);
}));
test('v7.114 refuses unauthorized third-party witness public key substitution',()=>scoped(v=>{
 const w=v.bundle.entries[0].original.decision.independent_recovery_witnesses[0];
 w.spki_sha256='f'.repeat(64);repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Recovery witness SPKI mismatch/);
}));
test('v7.114 rejects repeated original recovery ID',()=>scoped(v=>{
 v.bundle.entries[1].original.decision.recovery_id=v.bundle.entries[0].original.decision.recovery_id;repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Portable recovery ID replay/);
}));
test('v7.114 refuses changed historical recovery floor',()=>scoped(v=>{
 v.trust.pins.floor_sha256='0'.repeat(64);
 assert.throws(()=>verifyPortableHistory(v),/Independent historical rollback floor mismatch/);
}));
test('v7.114 refuses unsigned extra archive content even when digest repinned',()=>scoped(v=>{
 v.bundle.release_approved=true;repin(v);
 assert.throws(()=>verifyPortableHistory(v),/Unexpected portable archive fields/);
}));
