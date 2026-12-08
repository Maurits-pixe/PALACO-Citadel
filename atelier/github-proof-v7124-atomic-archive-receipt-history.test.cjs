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
 return {...base,oldKeys,newKeys,sign,previous_checkpoint,next_checkpoint,previous_observers,next_observers,
  previous_signatures,next_signatures,successor_approvals,
  external_previous_checkpoint_sha256,external_next_checkpoint_sha256,
  external_previous_observer_pins,external_next_observer_pins,
  external_checkpoint_observations:[]};
}
function scopedCheckpoint(fn){
 const v=checkpointFixture();
 try{return fn(v);}finally{fs.rmSync(v.directory,{recursive:true,force:true});}
}
const {GENESIS_SHA256:SUCCESSION_GENESIS_SHA256,entryDigest:successionEntryDigest,
 verifyCheckpointSuccessionHistory:verifySuccession}=require('./github-proof-v7119-checkpoint-succession-ledger.cjs');
const HANDOFF_FIELDS=[
 'directory','pins','external_transfer_proof_pins','independent_custodian_rosters',
 'external_transfer_observations','previous_checkpoint','previous_observers',
 'previous_signatures','next_checkpoint','next_observers','next_signatures',
 'successor_approvals','external_previous_checkpoint_sha256',
 'external_next_checkpoint_sha256','external_previous_observer_pins',
 'external_next_observer_pins','external_checkpoint_observations'
];
function successionFixture(){
 const first=checkpointFixture();
 try{
  const freshKeys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
  const freshObservers=freshKeys.map((k,i)=>({id:'checkpoint-third-'+(i+1),
   public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
   spki_sha256:fingerprint(k.publicKey)}));
  const freshPins=freshObservers.map(x=>x.spki_sha256);
  const next=checkpointPayload({checkpoint_sequence:3,
   previous_checkpoint_sha256:first.external_next_checkpoint_sha256,
   head_sha256:first.pins.head_sha256,
   floor_sequence:first.pins.floor_sequence,floor_sha256:first.pins.floor_sha256,
   snapshot_sha256:first.next_checkpoint.snapshot_sha256,observer_pins:freshPins});
  const freshSignatures=first.sign(next,freshKeys,freshObservers);
  const second={...first,previous_checkpoint:structuredClone(first.next_checkpoint),
   previous_observers:structuredClone(first.next_observers),previous_signatures:structuredClone(first.next_signatures),
   external_previous_checkpoint_sha256:first.external_next_checkpoint_sha256,
   external_previous_observer_pins:[...first.external_next_observer_pins],
   next_checkpoint:next,next_observers:freshObservers,next_signatures:freshSignatures,
   successor_approvals:first.sign(next,first.newKeys,first.next_observers),
   external_next_checkpoint_sha256:sha(canonical({payload:next,signatures:freshSignatures})),
   external_next_observer_pins:freshPins};
  const evidence=x=>Object.fromEntries(HANDOFF_FIELDS.map(key=>[key,x[key]]));
  const entries=[{sequence:1,previous_sha256:SUCCESSION_GENESIS_SHA256,evidence:evidence(first)}];
  entries.push({sequence:2,previous_sha256:successionEntryDigest(entries[0]),evidence:evidence(second)});
  const pins={genesis_sha256:SUCCESSION_GENESIS_SHA256,
   head_sha256:successionEntryDigest(entries[1]),
   floor_sequence:1,floor_sha256:successionEntryDigest(entries[0])};
  const external_checkpoint_pins={
   '1':first.external_previous_checkpoint_sha256,
   '2':first.external_next_checkpoint_sha256,
   '3':second.external_next_checkpoint_sha256};
  const independent_checkpoint_observer_rosters={
   '1':[...first.external_previous_observer_pins],
   '2':[...first.external_next_observer_pins],
   '3':[...second.external_next_observer_pins]};
  return {directory:first.directory,entries,pins,external_checkpoint_pins,
   independent_checkpoint_observer_rosters,external_checkpoint_observations:[]};
 }catch(error){fs.rmSync(first.directory,{recursive:true,force:true});throw error;}
}
function scopedSuccession(fn){
 const v=successionFixture();
 try{return fn(v);}finally{fs.rmSync(v.directory,{recursive:true,force:true});}
}
const {FILE:SUCCESSION_FILE,LOCK:SUCCESSION_LOCK,recover:recoverSuccession,
 commit:commitSuccession}=require('./github-proof-v7120-atomic-checkpoint-succession.cjs');
function storage(fn){
 const v=successionFixture(),directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7120-'));
 const first={...v.pins,head_sha256:successionEntryDigest(v.entries[0])};
 const base={directory,external_checkpoint_pins:v.external_checkpoint_pins,
  independent_checkpoint_observer_rosters:v.independent_checkpoint_observer_rosters,
  external_checkpoint_observations:v.external_checkpoint_observations};
 try{return fn({...v,storeDir:directory,first,base});}
 finally{fs.rmSync(directory,{recursive:true,force:true});fs.rmSync(v.directory,{recursive:true,force:true});}
}
const {SCHEMA,verifyPortableCheckpointHistory:verifyPortable}=require('./github-proof-v7121-portable-checkpoint-history.cjs');
function portableFixture(){
 const v=successionFixture();
 try{
  const snapshotBytes=fs.readFileSync(path.join(v.directory,CUSTODY_FILE),'utf8');
  const snapshotSha=sha(snapshotBytes);
  const original=v.entries[0].evidence;
  assert.equal(original.next_checkpoint.snapshot_sha256,snapshotSha);
  const archive={schema:SCHEMA,entries:structuredClone(v.entries),
   custody_snapshots:{[snapshotSha]:snapshotBytes}};
  const custody_trust_by_snapshot_sha256={
   [snapshotSha]:structuredClone({pins:original.pins,
    external_transfer_proof_pins:original.external_transfer_proof_pins,
    independent_custodian_rosters:original.independent_custodian_rosters,
    external_transfer_observations:original.external_transfer_observations})};
  const trust={pins:structuredClone(v.pins),
   external_checkpoint_pins:structuredClone(v.external_checkpoint_pins),
   independent_checkpoint_observer_rosters:structuredClone(v.independent_checkpoint_observer_rosters),
   external_checkpoint_observations:[],
   custody_trust_by_snapshot_sha256,expected_archive_sha256:sha(JSON.stringify(archive))};
  // Original source directories are destroyed before any portable verification.
  fs.rmSync(v.directory,{recursive:true,force:true});
  return {archive,trust,snapshotSha};
 }catch(error){fs.rmSync(v.directory,{recursive:true,force:true});throw error;}
}
const repinPortable=v=>{v.trust.expected_archive_sha256=sha(JSON.stringify(v.archive));};
const {DOMAIN:ARCHIVE_RECEIPT_DOMAIN,GENESIS_RECEIPT_SHA256,receiptPayload:archiveReceiptPayload,verifyArchiveReceipt}
 =require('./github-proof-v7122-independent-archive-receipts.cjs');
function receiptFixture(){
 const {archive,trust}=portableFixture();
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const archival_witnesses=keys.map((k,i)=>({
  id:'independent-archive-witness-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)
 }));
 const payload=archiveReceiptPayload({
  receipt_id:'checkpoint-archive-receipt-00000001',receipt_sequence:1,
  previous_receipt_sha256:GENESIS_RECEIPT_SHA256,
  archive_sha256:trust.expected_archive_sha256,
  checkpoint_head_sha256:trust.pins.head_sha256,checkpoint_count:archive.entries.length});
 const data=Buffer.concat([ARCHIVE_RECEIPT_DOMAIN,Buffer.from(canonical(payload))]);
 const attestations=keys.map((k,i)=>({
  witness_id:archival_witnesses[i].id,spki_sha256:archival_witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 return {keys,archive,trust,payload,attestations,archival_witnesses,
  external_witness_spki_sha256:archival_witnesses.map(w=>w.spki_sha256),
  external_receipt_sha256:sha(canonical({payload,attestations})),
  external_previous_receipt_sha256:GENESIS_RECEIPT_SHA256,
  spent_receipt_ids:[],external_receipt_observations:[]};
}
const {GENESIS_SHA256:ARCHIVE_HISTORY_GENESIS,entryDigest:archiveEntryDigest,
 verifyArchiveReceiptHistory:verifyArchiveHistory}=require('./github-proof-v7123-independent-archive-receipt-ledger.cjs');
function archiveReceiptHistoryFixture(){
 const a=receiptFixture(),b=receiptFixture();
 b.payload=archiveReceiptPayload({receipt_id:'checkpoint-archive-receipt-00000002',
  receipt_sequence:2,previous_receipt_sha256:a.external_receipt_sha256,
  archive_sha256:b.trust.expected_archive_sha256,
  checkpoint_head_sha256:b.trust.pins.head_sha256,checkpoint_count:b.archive.entries.length});
 const data=Buffer.concat([ARCHIVE_RECEIPT_DOMAIN,Buffer.from(canonical(b.payload))]);
 b.attestations=b.keys.map((k,i)=>({witness_id:b.archival_witnesses[i].id,
  spki_sha256:b.archival_witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 b.external_receipt_sha256=sha(canonical({payload:b.payload,attestations:b.attestations}));
 const evidence=x=>({archive:x.archive,trust:x.trust,payload:x.payload,
  attestations:x.attestations,archival_witnesses:x.archival_witnesses,
  external_witness_spki_sha256:x.external_witness_spki_sha256,
  external_receipt_sha256:x.external_receipt_sha256});
 const entries=[{sequence:1,previous_sha256:ARCHIVE_HISTORY_GENESIS,evidence:evidence(a)}];
 entries.push({sequence:2,previous_sha256:archiveEntryDigest(entries[0]),evidence:evidence(b)});
 const pins={genesis_sha256:ARCHIVE_HISTORY_GENESIS,head_sha256:archiveEntryDigest(entries[1]),
  floor_sequence:1,floor_sha256:archiveEntryDigest(entries[0])};
 const external_original_receipt_pins=Object.fromEntries(entries.map(e=>[
  e.evidence.payload.receipt_id,e.evidence.external_receipt_sha256]));
 const independent_archival_witness_rosters=Object.fromEntries(entries.map(e=>[
  e.evidence.payload.receipt_id,[...e.evidence.external_witness_spki_sha256]]));
 return {entries,pins,external_original_receipt_pins,independent_archival_witness_rosters,
  external_receipt_observations:[]};
}
const {FILE:ARCHIVE_STORE_FILE,LOCK:ARCHIVE_STORE_LOCK,recover:recoverArchiveStore,
 commit:commitArchiveStore}=require('./github-proof-v7124-atomic-archive-receipt-history.cjs');
function storage(fn){
 const v=archiveReceiptHistoryFixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7124-'));
 const first={...v.pins,head_sha256:archiveEntryDigest(v.entries[0])};
 const base={directory,external_original_receipt_pins:v.external_original_receipt_pins,
  independent_archival_witness_rosters:v.independent_archival_witness_rosters,
  external_receipt_observations:v.external_receipt_observations};
 try{return fn({...v,storeDir:directory,first,base});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
test('v7.124 commits initial signed archive receipt with independently pinned recovery',()=>storage(v=>{
 const r=commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.equal(r.receipt_count,1);assert.equal(r.authorization,'DENY');
 assert.equal(recoverArchiveStore({...v.base,pins:v.first,expected_snapshot_sha256:r.snapshot_sha256})
  .verified.receipt_count,1);
}));
test('v7.124 appends exactly one signed historical archive receipt atomically',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 const r=commitArchiveStore({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first});
 assert.equal(r.receipt_count,2);assert.equal(recoverArchiveStore({...v.base,pins:v.pins}).verified.receipt_count,2);
}));
test('v7.124 rejects stale original history against latest independent receipt head',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.pins}),
  /Independent latest archive receipt ledger head mismatch/);
}));
test('v7.124 refuses replacing snapshot without previous independently pinned head',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>commitArchiveStore({...v.base,entries:v.entries,pins:v.pins}),
  /Previous independently pinned archival receipt head required/);
}));
test('v7.124 rejects historical signed receipt prefix mutation before append',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 v.entries[0].evidence.payload.authorization='GO';
 assert.throws(()=>commitArchiveStore({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first}),
  /Historical archive receipt prefix altered/);
}));
test('v7.124 rejects alteration of historical external rollback floor pin',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 v.pins.floor_sha256='0'.repeat(64);
 assert.throws(()=>commitArchiveStore({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first}),
  /Historical archive receipt floor digest altered/);
}));
test('v7.124 rejects duplicate original receipt ID without changing persisted snapshot',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 v.entries[1].evidence.payload.receipt_id=v.entries[0].evidence.payload.receipt_id;
 assert.throws(()=>commitArchiveStore({...v.base,entries:v.entries,pins:v.pins,previous_pins:v.first}),
  /Historical receipt ID replay/);
 assert.equal(recoverArchiveStore({...v.base,pins:v.first}).verified.receipt_count,1);
}));
test('v7.124 refuses occupied exclusive writer lock and preserves crash evidence',()=>storage(v=>{
 fs.writeFileSync(path.join(v.storeDir,ARCHIVE_STORE_LOCK),'unresolved crash');
 assert.throws(()=>commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first}),/EEXIST/);
 assert.equal(fs.readFileSync(path.join(v.storeDir,ARCHIVE_STORE_LOCK),'utf8'),'unresolved crash');
}));
test('v7.124 refuses uncommitted temp as sole recovery source',()=>storage(v=>{
 fs.writeFileSync(path.join(v.storeDir,'.archive-receipts-aborted.tmp'),'partial');
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.first}),
  /Missing committed historical archive receipt snapshot/);
}));
test('v7.124 revalidates committed snapshot despite abandoned unrelated temp',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 fs.writeFileSync(path.join(v.storeDir,'.archive-receipts-aborted.tmp'),'partial');
 assert.equal(recoverArchiveStore({...v.base,pins:v.first}).verified.receipt_count,1);
}));
test('v7.124 rejects corrupted committed original snapshot',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 fs.appendFileSync(path.join(v.storeDir,ARCHIVE_STORE_FILE),'corrupt');
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.first}),/JSON|encoding changed/);
}));
test('v7.124 rejects wrong externally pinned exact snapshot SHA',()=>storage(v=>{
 const r=commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.first,expected_snapshot_sha256:'0'.repeat(64)}),
  /Historical archival receipt snapshot SHA mismatch/);
 assert.match(r.snapshot_sha256,/^[a-f0-9]{64}$/);
}));
test('v7.124 refuses external archival witness trust removal on recovery',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.first,independent_archival_witness_rosters:{}}),
  /Missing independently pinned original archival witness roster/);
}));
test('v7.124 refuses independently published split-view observation on recovery',()=>storage(v=>{
 commitArchiveStore({...v.base,entries:v.entries.slice(0,1),pins:v.first});
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.first,external_receipt_observations:[
  {receipt_id:'checkpoint-archive-receipt-00000001',receipt_sha256:'0'.repeat(64)}]}),
  /Conflicting independent published archive receipt/);
}));
test('v7.124 refuses snapshot symlink injection',()=>storage(v=>{
 fs.symlinkSync(path.join(v.storeDir,'untrusted.json'),path.join(v.storeDir,ARCHIVE_STORE_FILE));
 assert.throws(()=>recoverArchiveStore({...v.base,pins:v.first}),
  /Missing committed historical archive receipt snapshot|ELOOP|ENOENT/);
}));
test('v7.124 initial archive snapshot must have exactly one signed receipt',()=>storage(v=>{
 assert.throws(()=>commitArchiveStore({...v.base,entries:v.entries,pins:v.pins}),
  /Initial archive receipt snapshot must contain exactly one entry/);
}));
