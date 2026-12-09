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
const {DOMAIN:RECOVERY_125_DOMAIN,observedLock:observeRecovery125,
 payloadFor:payloadRecovery125,verifyRecoveryWitnesses:verifyRecovery125}
 =require('./github-proof-v7125-independent-recovery-witness.cjs');
function recoveryWitnessFixture(lockPresent=false){
 const h=archiveReceiptHistoryFixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7125-'));
 const pins={...h.pins,head_sha256:archiveEntryDigest(h.entries[0])};
 const base={directory,pins,external_original_receipt_pins:h.external_original_receipt_pins,
  independent_archival_witness_rosters:h.independent_archival_witness_rosters,
  external_receipt_observations:h.external_receipt_observations};
 const snapshot=commitArchiveStore({...base,entries:h.entries.slice(0,1)});
 if(lockPresent)fs.writeFileSync(path.join(directory,ARCHIVE_STORE_LOCK),'unresolved test writer crash');
 const observed=observeRecovery125(directory);
 const recovery_id='archive-recovery-attestation-000001';
 const decision=payloadRecovery125({recovery_id,snapshot_sha256:snapshot.snapshot_sha256,
  receipt_head_sha256:snapshot.head_sha256,
  floor_sequence:pins.floor_sequence,floor_sha256:pins.floor_sha256,
  receipt_count:snapshot.receipt_count,...observed});
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const independent_recovery_witnesses=keys.map((k,i)=>({
  id:'archive-recovery-witness-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)
 }));
 const data=Buffer.concat([RECOVERY_125_DOMAIN,Buffer.from(canonical(decision))]);
 const attestations=keys.map((k,i)=>({
  witness_id:independent_recovery_witnesses[i].id,
  spki_sha256:independent_recovery_witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 return {...base,recovery_id,decision,attestations,independent_recovery_witnesses,
  trusted_recovery_witness_spki_sha256:independent_recovery_witnesses.map(w=>w.spki_sha256),
  expected_snapshot_sha256:snapshot.snapshot_sha256,
  external_decision_sha256:sha(canonical({decision,attestations})),
  spent_recovery_ids:[],external_recovery_observations:[],keys};
}
function scopedRecovery125(fn,locked=false){
 const v=recoveryWitnessFixture(locked);
 try{return fn(v);}finally{fs.rmSync(v.directory,{recursive:true,force:true});}
}
const {GENESIS_SHA256:RECOVERY_126_GENESIS,
 entryDigest:recovery126Digest,verifyRecoveryWitnessHistory:verifyRecovery126}
 =require('./github-proof-v7126-recovery-witness-history.cjs');
function recovery126Fixture(){
 const v=recoveryWitnessFixture();
 const evidence=x=>({
  directory:x.directory,pins:x.pins,
  external_original_receipt_pins:x.external_original_receipt_pins,
  independent_archival_witness_rosters:x.independent_archival_witness_rosters,
  external_receipt_observations:x.external_receipt_observations,
  expected_snapshot_sha256:x.expected_snapshot_sha256,
  recovery_id:x.recovery_id,decision:x.decision,attestations:x.attestations,
  independent_recovery_witnesses:x.independent_recovery_witnesses,
  trusted_recovery_witness_spki_sha256:x.trusted_recovery_witness_spki_sha256,
  external_decision_sha256:x.external_decision_sha256});
 const old=evidence(v);
 const next=structuredClone(old);
 next.recovery_id='archive-recovery-attestation-000002';
 next.decision=payloadRecovery125({...old.decision,recovery_id:next.recovery_id});
 const bytes=Buffer.concat([RECOVERY_125_DOMAIN,Buffer.from(canonical(next.decision))]);
 next.attestations=v.keys.map((k,i)=>({
  witness_id:next.independent_recovery_witnesses[i].id,
  spki_sha256:next.independent_recovery_witnesses[i].spki_sha256,
  signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
 next.external_decision_sha256=sha(canonical({decision:next.decision,attestations:next.attestations}));
 const entries=[{sequence:1,previous_sha256:RECOVERY_126_GENESIS,
  previous_decision_sha256:RECOVERY_126_GENESIS,evidence:old}];
 entries.push({sequence:2,previous_sha256:recovery126Digest(entries[0]),
  previous_decision_sha256:old.external_decision_sha256,evidence:next});
 const pins={genesis_sha256:RECOVERY_126_GENESIS,
  head_sha256:recovery126Digest(entries[1]),floor_sequence:1,
  floor_sha256:recovery126Digest(entries[0])};
 const external_original_decision_pins=Object.fromEntries(entries.map(e=>[
  e.evidence.recovery_id,e.evidence.external_decision_sha256]));
 const independent_historical_recovery_witness_rosters=Object.fromEntries(entries.map(e=>[
  e.evidence.recovery_id,[...e.evidence.trusted_recovery_witness_spki_sha256]]));
 return {directory:v.directory,entries,pins,external_original_decision_pins,
  independent_historical_recovery_witness_rosters,external_recovery_observations:[]};
}
function scopedRecovery126(fn){
 const v=recovery126Fixture();
 try{return fn(v);}finally{fs.rmSync(v.directory,{recursive:true,force:true});}
}
const {FILE:RECOVERY_127_FILE,LOCK:RECOVERY_127_LOCK,
 commit:commitRecovery127,recover:recoverRecovery127}
 =require('./github-proof-v7127-atomic-recovery-witness-history.cjs');
function storage127(fn){
 const v=recovery126Fixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7127-'));
 const first={...v.pins,head_sha256:recovery126Digest(v.entries[0])};
 const base={directory,external_original_decision_pins:v.external_original_decision_pins,
  independent_historical_recovery_witness_rosters:v.independent_historical_recovery_witness_rosters,
  external_recovery_observations:v.external_recovery_observations};
 try{return fn({...v,storage_directory:directory,first,base});}
 finally{fs.rmSync(directory,{recursive:true,force:true});fs.rmSync(v.directory,{recursive:true,force:true});}
}
const {SCHEMA:RECOVERY_128_SCHEMA,verifyPortableRecoveryHistory:verifyRecovery128}
 =require('./github-proof-v7128-portable-recovery-history.cjs');
function portableRecovery128Fixture(){
 const v=recovery126Fixture();
 try{
  const snapshotBytes=fs.readFileSync(path.join(v.directory,ARCHIVE_STORE_FILE),'utf8');
  const snapshotSha=sha(snapshotBytes),ev=v.entries[0].evidence;
  assert.equal(ev.expected_snapshot_sha256,snapshotSha);
  const archive={schema:RECOVERY_128_SCHEMA,entries:structuredClone(v.entries),
   receipt_snapshots:{[snapshotSha]:snapshotBytes}};
  const receipt_trust_by_snapshot_sha256={
   [snapshotSha]:structuredClone({pins:ev.pins,
    external_original_receipt_pins:ev.external_original_receipt_pins,
    independent_archival_witness_rosters:ev.independent_archival_witness_rosters,
    external_receipt_observations:ev.external_receipt_observations})};
  const trust={pins:structuredClone(v.pins),
   external_original_decision_pins:structuredClone(v.external_original_decision_pins),
   independent_historical_recovery_witness_rosters:
    structuredClone(v.independent_historical_recovery_witness_rosters),
   external_recovery_observations:[],receipt_trust_by_snapshot_sha256,
   expected_archive_sha256:sha(JSON.stringify(archive))};
  // Every original directory is removed before the verifier starts.
  fs.rmSync(v.directory,{recursive:true,force:true});
  return {archive,trust,snapshotSha};
 }catch(err){fs.rmSync(v.directory,{recursive:true,force:true});throw err;}
}
const repin128=v=>{v.trust.expected_archive_sha256=sha(JSON.stringify(v.archive));};
const {DOMAIN:RECOVERY_129_DOMAIN,GENESIS_RECEIPT_SHA256:RECOVERY_129_GENESIS,
 receiptPayload:recovery129Payload,verifyRecoveryCustodyReceipt:verifyRecovery129}
 =require('./github-proof-v7129-independent-portable-recovery-receipts.cjs');
function recovery129Fixture(){
 const {archive,trust}=portableRecovery128Fixture();
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const independent_custody_witnesses=keys.map((k,i)=>({
  id:'portable-recovery-custodian-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)
 }));
 const payload=recovery129Payload({receipt_id:'portable-recovery-custody-00000001',
  receipt_sequence:1,previous_receipt_sha256:RECOVERY_129_GENESIS,
  archive_sha256:trust.expected_archive_sha256,
  recovery_head_sha256:trust.pins.head_sha256,recovery_count:archive.entries.length});
 const data=Buffer.concat([RECOVERY_129_DOMAIN,Buffer.from(canonical(payload))]);
 const attestations=keys.map((k,i)=>({
  witness_id:independent_custody_witnesses[i].id,
  spki_sha256:independent_custody_witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 return {keys,archive,trust,payload,attestations,independent_custody_witnesses,
  external_custody_witness_spki_sha256:independent_custody_witnesses.map(w=>w.spki_sha256),
  external_receipt_sha256:sha(canonical({payload,attestations})),
  external_previous_receipt_sha256:RECOVERY_129_GENESIS,
  independent_spent_receipt_ids:[],external_receipt_observations:[]};
}
const {GENESIS_SHA256:RECOVERY_130_GENESIS,entryDigest:recovery130Digest,
 verifyRecoveryCustodyReceiptHistory:verifyRecovery130}
 =require('./github-proof-v7130-recovery-custody-receipt-history.cjs');
function recovery130Fixture(){
 const first=recovery129Fixture(),second=recovery129Fixture();
 second.payload=recovery129Payload({
  receipt_id:'portable-recovery-custody-00000002',
  receipt_sequence:2,previous_receipt_sha256:first.external_receipt_sha256,
  archive_sha256:second.trust.expected_archive_sha256,
  recovery_head_sha256:second.trust.pins.head_sha256,
  recovery_count:second.archive.entries.length});
 const bytes=Buffer.concat([RECOVERY_129_DOMAIN,Buffer.from(canonical(second.payload))]);
 second.attestations=second.keys.map((k,i)=>({
  witness_id:second.independent_custody_witnesses[i].id,
  spki_sha256:second.independent_custody_witnesses[i].spki_sha256,
  signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
 second.external_receipt_sha256=sha(canonical({payload:second.payload,
  attestations:second.attestations}));
 const evidence=x=>({archive:x.archive,trust:x.trust,payload:x.payload,
  attestations:x.attestations,
  independent_custody_witnesses:x.independent_custody_witnesses,
  external_custody_witness_spki_sha256:x.external_custody_witness_spki_sha256,
  external_receipt_sha256:x.external_receipt_sha256});
 const entries=[{sequence:1,previous_sha256:RECOVERY_130_GENESIS,
  evidence:evidence(first)}];
 entries.push({sequence:2,previous_sha256:recovery130Digest(entries[0]),
  evidence:evidence(second)});
 const pins={genesis_sha256:RECOVERY_130_GENESIS,
  head_sha256:recovery130Digest(entries[1]),
  floor_sequence:1,floor_sha256:recovery130Digest(entries[0])};
 const external_original_receipt_pins=Object.fromEntries(entries.map(e=>[
  e.evidence.payload.receipt_id,e.evidence.external_receipt_sha256]));
 const independent_historical_custody_witness_rosters=Object.fromEntries(entries.map(e=>[
  e.evidence.payload.receipt_id,[...e.evidence.external_custody_witness_spki_sha256]]));
 return {entries,pins,external_original_receipt_pins,
  independent_historical_custody_witness_rosters,external_receipt_observations:[]};
}
const {FILE:CUSTODY_131_FILE,LOCK:CUSTODY_131_LOCK,
 recover:recoverCustody131,commit:commitCustody131}
 =require('./github-proof-v7131-atomic-recovery-custody-history.cjs');
function storage131(fn){
 const v=recovery130Fixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7131-'));
 const first={...v.pins,head_sha256:recovery130Digest(v.entries[0])};
 const base={directory,external_original_receipt_pins:v.external_original_receipt_pins,
  independent_historical_custody_witness_rosters:v.independent_historical_custody_witness_rosters,
  external_receipt_observations:v.external_receipt_observations};
 try{return fn({...v,storeDir:directory,first,base});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
const {SCHEMA:RECOVERY_132_SCHEMA,decodeSnapshot:decodeRecovery132,
 verifyPortableRecoveryCustodyHistory:verifyRecovery132}
 =require('./github-proof-v7132-portable-recovery-custody-history.cjs');
function portableCustody132Fixture(){
 const v=recovery130Fixture();
 // Both nested portable recovery source directories were already deleted
 // by recovery129Fixture() before this portable archive is made.
 const custody_snapshot_bytes=JSON.stringify({
  schema:'palaco.citadel.atelier.stored-recovery-custody-history/1',
  entries:structuredClone(v.entries)});
 const archive={schema:RECOVERY_132_SCHEMA,custody_snapshot_bytes};
 const trust={expected_archive_sha256:sha(JSON.stringify(archive)),
  expected_snapshot_sha256:sha(custody_snapshot_bytes),
  pins:structuredClone(v.pins),
  external_original_receipt_pins:structuredClone(v.external_original_receipt_pins),
  independent_historical_custody_witness_rosters:
   structuredClone(v.independent_historical_custody_witness_rosters),
  external_receipt_observations:[]};
 return {archive,trust};
}
const repin132=v=>{v.trust.expected_archive_sha256=sha(JSON.stringify(v.archive));};
const {DOMAIN:CUSTODY_133_DOMAIN,GENESIS_RECEIPT_SHA256:CUSTODY_133_GENESIS,
 receiptPayload:custody133Payload,verifyPortableCustodyArchiveReceipt:verifyCustody133}
 =require('./github-proof-v7133-independent-portable-custody-archive-receipts.cjs');
function custody133Fixture(){
 const {archive,trust}=portableCustody132Fixture();
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const independent_archive_witnesses=keys.map((k,i)=>({
  id:'independent-custody-archive-witness-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)
 }));
 const payload=custody133Payload({
  receipt_id:'portable-custody-archive-receipt-000001',
  receipt_sequence:1,previous_receipt_sha256:CUSTODY_133_GENESIS,
  archive_sha256:trust.expected_archive_sha256,
  snapshot_sha256:trust.expected_snapshot_sha256,
  custody_head_sha256:trust.pins.head_sha256,
  custody_count:JSON.parse(archive.custody_snapshot_bytes).entries.length});
 const data=Buffer.concat([CUSTODY_133_DOMAIN,Buffer.from(canonical(payload))]);
 const attestations=keys.map((k,i)=>({
  witness_id:independent_archive_witnesses[i].id,
  spki_sha256:independent_archive_witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 return {keys,archive,trust,payload,attestations,independent_archive_witnesses,
  external_archive_witness_spki_sha256:independent_archive_witnesses.map(w=>w.spki_sha256),
  external_receipt_sha256:sha(canonical({payload,attestations})),
  external_previous_receipt_sha256:CUSTODY_133_GENESIS,
  independent_spent_receipt_ids:[],external_receipt_observations:[]};
}
const {GENESIS_SHA256:ARCHIVE_134_GENESIS,entryDigest:archive134Digest,
 verifyCustodyArchiveReceiptHistory:verifyArchive134}
 =require('./github-proof-v7134-custody-archive-receipt-history.cjs');
function archive134Fixture(){
 const first=custody133Fixture(),second=custody133Fixture();
 second.payload=custody133Payload({
  receipt_id:'portable-custody-archive-receipt-000002',
  receipt_sequence:2,previous_receipt_sha256:first.external_receipt_sha256,
  archive_sha256:second.trust.expected_archive_sha256,
  snapshot_sha256:second.trust.expected_snapshot_sha256,
  custody_head_sha256:second.trust.pins.head_sha256,
  custody_count:JSON.parse(second.archive.custody_snapshot_bytes).entries.length});
 const bytes=Buffer.concat([CUSTODY_133_DOMAIN,Buffer.from(canonical(second.payload))]);
 second.attestations=second.keys.map((k,i)=>({
  witness_id:second.independent_archive_witnesses[i].id,
  spki_sha256:second.independent_archive_witnesses[i].spki_sha256,
  signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}));
 second.external_receipt_sha256=sha(canonical({payload:second.payload,
  attestations:second.attestations}));
 const evidence=x=>({archive:x.archive,trust:x.trust,payload:x.payload,
  attestations:x.attestations,
  independent_archive_witnesses:x.independent_archive_witnesses,
  external_archive_witness_spki_sha256:x.external_archive_witness_spki_sha256,
  external_receipt_sha256:x.external_receipt_sha256});
 const entries=[{sequence:1,previous_sha256:ARCHIVE_134_GENESIS,
  evidence:evidence(first)}];
 entries.push({sequence:2,previous_sha256:archive134Digest(entries[0]),
  evidence:evidence(second)});
 const pins={genesis_sha256:ARCHIVE_134_GENESIS,
  head_sha256:archive134Digest(entries[1]),
  floor_sequence:1,floor_sha256:archive134Digest(entries[0])};
 const external_original_receipt_pins=Object.fromEntries(entries.map(e=>[
  e.evidence.payload.receipt_id,e.evidence.external_receipt_sha256]));
 const independent_historical_archive_witness_rosters=Object.fromEntries(entries.map(e=>[
  e.evidence.payload.receipt_id,[...e.evidence.external_archive_witness_spki_sha256]]));
 return {entries,pins,external_original_receipt_pins,
  independent_historical_archive_witness_rosters,external_receipt_observations:[]};
}
const {FILE:ARCHIVE_135_FILE,LOCK:ARCHIVE_135_LOCK,
 recover:recoverArchive135,commit:commitArchive135}
 =require('./github-proof-v7135-atomic-custody-archive-receipt-history.cjs');
function storage135(fn){
 const v=archive134Fixture();
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7135-'));
 const first={...v.pins,head_sha256:archive134Digest(v.entries[0])};
 const base={directory,external_original_receipt_pins:v.external_original_receipt_pins,
  independent_historical_archive_witness_rosters:v.independent_historical_archive_witness_rosters,
  external_receipt_observations:v.external_receipt_observations};
 try{return fn({...v,storeDir:directory,first,base});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}

const {SCHEMA:PORTABLE_136_SCHEMA,verifyPortableCustodyArchiveHistory:verifyPortable136,
 decodeSnapshot:decodePortable136}=require('./github-proof-v7136-portable-custody-archive-history.cjs');
const {snapshotText:snapshot135}=require('./github-proof-v7135-atomic-custody-archive-receipt-history.cjs');
function portable136Fixture(){
 const v=archive134Fixture();
 const snapshot_bytes=snapshot135(structuredClone(v.entries));
 const archive={schema:PORTABLE_136_SCHEMA,snapshot_bytes};
 const trust={expected_archive_sha256:sha(JSON.stringify(archive)),
  expected_snapshot_sha256:sha(snapshot_bytes),
  pins:structuredClone(v.pins),
  external_original_receipt_pins:structuredClone(v.external_original_receipt_pins),
  independent_historical_archive_witness_rosters:structuredClone(v.independent_historical_archive_witness_rosters),
  external_receipt_observations:[]};
 return {archive,trust};
}
const repin136=v=>v.trust.expected_archive_sha256=sha(JSON.stringify(v.archive));
test('v7.136 verifies two original signed historical custody receipts offline without original storage',()=>{
 const v=portable136Fixture(),r=verifyPortable136(v);
 assert.equal(r.receipt_count,2);assert.equal(r.portable_review_only_verified,true);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.equal(r.snapshot_sha256,v.trust.expected_snapshot_sha256);
});
test('v7.136 rejects missing independent portable archive digest',()=>{
 const v=portable136Fixture();delete v.trust.expected_archive_sha256;
 assert.throws(()=>verifyPortable136(v),/Independently pinned portable custody archive SHA required/);
});
test('v7.136 rejects missing independently pinned original snapshot digest',()=>{
 const v=portable136Fixture();delete v.trust.expected_snapshot_sha256;
 assert.throws(()=>verifyPortable136(v),/Independently pinned exact custody archive snapshot SHA required/);
});
test('v7.136 refuses modified outer archive without independently anchored SHA',()=>{
 const v=portable136Fixture();v.archive.snapshot_bytes+=' ';
 assert.throws(()=>verifyPortable136(v),/Portable custody archive differs from independent external SHA anchor/);
});
test('v7.136 refuses original snapshot byte substitution even with new outer archive SHA',()=>{
 const v=portable136Fixture();v.archive.snapshot_bytes+=' ';repin136(v);
 assert.throws(()=>verifyPortable136(v),/Original custody archive receipt snapshot differs from independent SHA/);
});
test('v7.136 refuses original snapshot digest replacement despite matching outer SHA',()=>{
 const v=portable136Fixture();v.trust.expected_snapshot_sha256='0'.repeat(64);
 assert.throws(()=>verifyPortable136(v),/Original custody archive receipt snapshot differs from independent SHA/);
});
test('v7.136 rejects unknown archive GO authority field',()=>{
 const v=portable136Fixture();v.archive.release_approved=true;
 assert.throws(()=>verifyPortable136(v),/Unexpected portable custody archive receipt fields/);
});
test('v7.136 rejects injected release authorization in independently supplied trust',()=>{
 const v=portable136Fixture();v.trust.authorized=true;
 assert.throws(()=>verifyPortable136(v),/Independent portable custody archive receipt trust fields missing or unexpected/);
});
test('v7.136 refuses externally substituted original custody archive history head',()=>{
 const v=portable136Fixture();v.trust.pins.head_sha256='0'.repeat(64);
 assert.throws(()=>verifyPortable136(v),/Independent latest custody archive receipt ledger head mismatch/);
});
test('v7.136 refuses altered external floor digest',()=>{
 const v=portable136Fixture();v.trust.pins.floor_sha256='0'.repeat(64);
 assert.throws(()=>verifyPortable136(v),/Independent historical custody archive rollback floor mismatch/);
});
test('v7.136 refuses missing independent original archive receipt SHA register',()=>{
 const v=portable136Fixture();delete v.trust.external_original_receipt_pins['portable-custody-archive-receipt-000002'];
 assert.throws(()=>verifyPortable136(v),/Missing independent original signed custody archive receipt SHA/);
});
test('v7.136 refuses substituted historical independent archive witness SPKI roster',()=>{
 const v=portable136Fixture();v.trust.independent_historical_archive_witness_rosters[
  'portable-custody-archive-receipt-000002']=['0'.repeat(64),'1'.repeat(64)];
 assert.throws(()=>verifyPortable136(v),/Historical custody archive witness roster differs from external pin/);
});
test('v7.136 rejects forged historical Ed25519 archive receipt even with independent archive and snapshot repins',()=>{
 const v=portable136Fixture(),s=JSON.parse(v.archive.snapshot_bytes);
 s.entries[1].evidence.attestations[0].signature=s.entries[1].evidence.attestations[1].signature;
 v.archive.snapshot_bytes=JSON.stringify(s);
 v.trust.expected_snapshot_sha256=sha(v.archive.snapshot_bytes);repin136(v);
 assert.throws(()=>verifyPortable136(v),/Invalid independently signed portable custody archive receipt/);
});
test('v7.136 refuses reordered original signed receipt history even with repinned bytes',()=>{
 const v=portable136Fixture(),s=JSON.parse(v.archive.snapshot_bytes);
 s.entries.reverse();v.archive.snapshot_bytes=JSON.stringify(s);
 v.trust.expected_snapshot_sha256=sha(v.archive.snapshot_bytes);repin136(v);
 assert.throws(()=>verifyPortable136(v),/Custody archive receipt history gap or reordering/);
});
test('v7.136 refuses conflicting external custody publication',()=>{
 const v=portable136Fixture();v.trust.external_receipt_observations=[
 {receipt_id:'portable-custody-archive-receipt-000002',receipt_sha256:'0'.repeat(64)}];
 assert.throws(()=>verifyPortable136(v),/Conflicting independent custody archive receipt publication/);
});
test('v7.136 refuses contradictory independent receipt observers',()=>{
 const v=portable136Fixture();v.trust.external_receipt_observations=[
 {receipt_id:'portable-custody-archive-receipt-000002',receipt_sha256:'0'.repeat(64)},
 {receipt_id:'portable-custody-archive-receipt-000002',receipt_sha256:'1'.repeat(64)}];
 assert.throws(()=>verifyPortable136(v),/Independent historical custody archive observers report split view/);
});


 // v7.137 transport boundary tests reuse the full v7.136 signed fixture.
const {verifyExactPortableArchive:verifyExact137}=require('./github-proof-v7137-exact-portable-archive-ingress.cjs');
const {MAX_BYTES:MAX_137}=require('./github-proof-v7136-portable-custody-archive-history.cjs');
function exact137Fixture(){
 const v=portable136Fixture();
 return {bytes:Buffer.from(JSON.stringify(v.archive)),trust:v.trust};
}
const repin137=v=>{v.trust.expected_archive_sha256=sha(v.bytes);};
test('v7.137 verifies exact raw archive bytes and full nested signatures offline',()=>{
 const v=exact137Fixture(),r=verifyExact137(v);
 assert.equal(r.receipt_count,2);
 assert.equal(r.exact_transport_sha256,sha(v.bytes));
 assert.equal(r.exact_transport_byte_count,v.bytes.length);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.ok(Object.isFrozen(r));
});
test('v7.137 rejects a parsed object instead of bytes',()=>{
 assert.throws(()=>verifyExact137({bytes:{},trust:{}}),/Buffer required/);
});
test('v7.137 rejects empty and oversized transport',()=>{
 for(const bytes of [Buffer.alloc(0),Buffer.alloc(MAX_137+1)])
  assert.throws(()=>verifyExact137({bytes,trust:{}}),/byte budget/);
});
test('v7.137 rejects shared backing memory',()=>{
 const bytes=Buffer.from(new SharedArrayBuffer(32));
 assert.throws(()=>verifyExact137({bytes,trust:{}}),/backing memory/);
});
test('v7.137 rejects missing independent transport anchor',()=>{
 const v=exact137Fixture();delete v.trust.expected_archive_sha256;
 assert.throws(()=>verifyExact137(v),/Independent exact archive SHA required/);
});
test('v7.137 rejects an unpinned change in transport bytes',()=>{
 const v=exact137Fixture();v.bytes=Buffer.concat([v.bytes,Buffer.from(' ')]);
 assert.throws(()=>verifyExact137(v),/transport SHA mismatch/);
});
test('v7.137 rejects whitespace even with a repinned transport hash',()=>{
 const v=exact137Fixture();v.bytes=Buffer.concat([v.bytes,Buffer.from(' ')]);repin137(v);
 assert.throws(()=>verifyExact137(v),/Non-exact portable archive JSON encoding/);
});
test('v7.137 rejects duplicate outer fields even with a repinned transport hash',()=>{
 const v=exact137Fixture();v.bytes=Buffer.from('{"schema":"shadow",'+v.bytes.toString().slice(1));repin137(v);
 assert.throws(()=>verifyExact137(v),/Non-exact portable archive JSON encoding/);
});
test('v7.137 rejects malformed UTF-8 even with a repinned transport hash',()=>{
 const v=exact137Fixture();v.bytes=Buffer.from([0xc0,0xaf]);repin137(v);
 assert.throws(()=>verifyExact137(v),TypeError);
});
test('v7.137 rejects UTF-8 BOM even with a repinned transport hash',()=>{
 const v=exact137Fixture();v.bytes=Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),v.bytes]);repin137(v);
 assert.throws(()=>verifyExact137(v),SyntaxError);
});
test('v7.137 cannot bypass original snapshot SHA verification',()=>{
 const v=exact137Fixture();v.trust.expected_snapshot_sha256='0'.repeat(64);
 assert.throws(()=>verifyExact137(v),/Original custody archive receipt snapshot differs from independent SHA/);
});
test('v7.137 cannot bypass externally pinned original history head',()=>{
 const v=exact137Fixture();v.trust.pins.head_sha256='0'.repeat(64);
 assert.throws(()=>verifyExact137(v),/Independent latest custody archive receipt ledger head mismatch/);
});


const {DOMAIN:DOMAIN138,payloadFor:payload138,verifyTransportAttestation:verify138}=
 require('./github-proof-v7138-independent-transport-attestation.cjs');
function fixture138(){
 const v=exact137Fixture(),keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const witnesses=keys.map((k,i)=>({id:'transport-witness-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 const external_witness_pins=witnesses.map(w=>w.spki_sha256);
 const external_attestation_id='offline-transport-00000001';
 const payload=payload138({attestation_id:external_attestation_id,verified:verifyExact137(v),
  witness_pins:external_witness_pins});
 const data=Buffer.concat([Buffer.from(DOMAIN138),Buffer.from(canonical(payload))]);
 const attestations=keys.map((k,i)=>({witness_id:witnesses[i].id,spki_sha256:witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 return {...v,witnesses,external_witness_pins,external_attestation_id,payload,attestations,
  external_attestation_sha256:sha(canonical({payload,attestations})),spent_ids:[],external_observations:[]};
}
test('v7.138 accepts exact offline bytes and two independently pinned transport signatures',()=>{
 const v=fixture138(),r=verify138(v);
 assert.equal(r.attestation_sha256,v.external_attestation_sha256);
 assert.equal(r.archive_sha256,sha(v.bytes));assert.equal(r.independent_witnesses_verified,2);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.ok(Object.isFrozen(r));
});
test('v7.138 refuses modified archive transport',()=>{
 const v=fixture138();v.bytes[0]^=1;assert.throws(()=>verify138(v),/transport SHA mismatch/);
});
test('v7.138 refuses signed payload with altered length',()=>{
 const v=fixture138();v.payload.transport_byte_count++;assert.throws(()=>verify138(v),/payload differs/);
});
test('v7.138 refuses alternate independent attestation ID',()=>{
 const v=fixture138();v.external_attestation_id='offline-transport-00000002';
 assert.throws(()=>verify138(v),/payload differs/);
});
test('v7.138 refuses replayed attestation ID',()=>{
 const v=fixture138();v.spent_ids.push(v.external_attestation_id);assert.throws(()=>verify138(v),/attestation replay/);
});
test('v7.138 refuses duplicate independent witness key',()=>{
 const v=fixture138();v.external_witness_pins[1]=v.external_witness_pins[0];
 assert.throws(()=>verify138(v),/Two distinct/);
});
test('v7.138 refuses original archival witness as transport witness',()=>{
 const v=fixture138(),outer=JSON.parse(v.bytes.toString());
 const historic=JSON.parse(outer.snapshot_bytes).entries[0].evidence.independent_archive_witnesses[0];
 v.witnesses[0]={id:historic.id,public_key_pem:historic.public_key_pem,spki_sha256:historic.spki_sha256};
 v.external_witness_pins[0]=historic.spki_sha256;
 v.payload.witness_pins=[...v.external_witness_pins].sort();
 assert.throws(()=>verify138(v),/overlaps original historical signer/);
});
test('v7.138 refuses repeated signer even with two signature records',()=>{
 const v=fixture138();v.attestations[1]={...v.attestations[0]};
 assert.throws(()=>verify138(v),/repeated transport signer/);
});
test('v7.138 refuses forged signature',()=>{
 const v=fixture138();v.attestations[0].signature=v.attestations[1].signature;
 assert.throws(()=>verify138(v),/Invalid transport signature/);
});
test('v7.138 refuses substituted external attestation digest',()=>{
 const v=fixture138();v.external_attestation_sha256='0'.repeat(64);
 assert.throws(()=>verify138(v),/attestation SHA mismatch/);
});
test('v7.138 refuses conflicting external publication',()=>{
 const v=fixture138();v.external_observations=[{attestation_id:v.external_attestation_id,attestation_sha256:'0'.repeat(64)}];
 assert.throws(()=>verify138(v),/Conflicting external transport observation/);
});
test('v7.138 refuses external split view',()=>{
 const v=fixture138();v.external_observations=['0','1'].map(x=>({attestation_id:v.external_attestation_id,attestation_sha256:x.repeat(64)}));
 assert.throws(()=>verify138(v),/External transport split view/);
});
test('v7.138 refuses injected release authority',()=>{
 const v=fixture138();v.payload.release_approved=true;assert.throws(()=>verify138(v),/payload differs/);
});


const {GENESIS_SHA256:GENESIS139,entryDigest:digest139,verifyTransportLedger:verify139}=
 require('./github-proof-v7139-transport-attestation-ledger.cjs');
function fixture139(){
 const a=fixture138(),b=fixture138();
 // fixture138 uses a fixed signed ID; create a separately signed second
 // observation with a distinct ID and separately pinned transport witnesses.
 const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 b.witnesses=keys.map((k,i)=>({id:'transport-second-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 b.external_witness_pins=b.witnesses.map(w=>w.spki_sha256);
 b.external_attestation_id='offline-transport-00000002';
 b.payload=payload138({attestation_id:b.external_attestation_id,verified:verifyExact137(b),
  witness_pins:b.external_witness_pins});
 const data=Buffer.concat([Buffer.from(DOMAIN138),Buffer.from(canonical(b.payload))]);
 b.attestations=keys.map((k,i)=>({witness_id:b.witnesses[i].id,spki_sha256:b.witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 b.external_attestation_sha256=sha(canonical({payload:b.payload,attestations:b.attestations}));
 const evidence=x=>({archive_bytes_base64:x.bytes.toString('base64'),trust:x.trust,
  payload:x.payload,attestations:x.attestations,witnesses:x.witnesses});
 const entries=[{sequence:1,previous_sha256:GENESIS139,evidence:evidence(a)}];
 entries.push({sequence:2,previous_sha256:digest139(entries[0]),evidence:evidence(b)});
 return {entries,pins:{genesis_sha256:GENESIS139,head_sha256:digest139(entries[1]),
  floor_sequence:1,floor_sha256:digest139(entries[0])},
  external_attestation_pins:Object.fromEntries([a,b].map(x=>[x.external_attestation_id,x.external_attestation_sha256])),
  external_witness_rosters:Object.fromEntries([a,b].map(x=>[x.external_attestation_id,x.external_witness_pins])),
  external_observations:[]};
}
test('v7.139 replays two original dual-signed offline transport proofs',()=>{
 const v=fixture139(),r=verify139(v);assert.equal(r.attestation_count,2);
 assert.equal(r.head_sha256,v.pins.head_sha256);assert.equal(r.authorization,'DENY');
 assert.equal(r.release_approved,false);assert.ok(Object.isFrozen(r.attestations));
});
test('v7.139 rejects empty history',()=>{
 const v=fixture139();v.entries=[];assert.throws(()=>verify139(v),/Bounded nonempty/);
});
test('v7.139 rejects substituted genesis',()=>{
 const v=fixture139();v.pins.genesis_sha256='0'.repeat(64);assert.throws(()=>verify139(v),/genesis mismatch/);
});
test('v7.139 rejects reordered entries',()=>{
 const v=fixture139();v.entries.reverse();assert.throws(()=>verify139(v),/gap or reordering/);
});
test('v7.139 rejects broken predecessor',()=>{
 const v=fixture139();v.entries[1].previous_sha256=GENESIS139;assert.throws(()=>verify139(v),/predecessor mismatch/);
});
test('v7.139 rejects replayed original attestation',()=>{
 const v=fixture139();v.entries[1].evidence=structuredClone(v.entries[0].evidence);
 assert.throws(()=>verify139(v),/Historical transport attestation replay/);
});
test('v7.139 rejects missing original attestation pin',()=>{
 const v=fixture139();delete v.external_attestation_pins['offline-transport-00000002'];
 assert.throws(()=>verify139(v),/Missing independent original attestation SHA/);
});
test('v7.139 rejects missing historical roster',()=>{
 const v=fixture139();delete v.external_witness_rosters['offline-transport-00000002'];
 assert.throws(()=>verify139(v),/Missing independent historical transport roster/);
});
test('v7.139 rejects substituted historical roster',()=>{
 const v=fixture139();v.external_witness_rosters['offline-transport-00000002']=['0'.repeat(64),'1'.repeat(64)];
 assert.throws(()=>verify139(v),/payload differs/);
});
test('v7.139 rejects truncation below rollback floor even with a substituted head',()=>{
 const v=fixture139();v.pins.floor_sequence=2;v.pins.floor_sha256=v.pins.head_sha256;
 v.entries.pop();v.pins.head_sha256=digest139(v.entries[0]);
 assert.throws(()=>verify139(v),/below independent rollback floor/);
});
test('v7.139 rejects substituted rollback digest',()=>{
 const v=fixture139();v.pins.floor_sha256='0'.repeat(64);assert.throws(()=>verify139(v),/rollback floor mismatch/);
});
test('v7.139 rejects substituted final head',()=>{
 const v=fixture139();v.pins.head_sha256='0'.repeat(64);assert.throws(()=>verify139(v),/latest transport ledger head mismatch/);
});
test('v7.139 rejects noncanonical base64 archive encoding',()=>{
 const v=fixture139();v.entries[0].evidence.archive_bytes_base64+='\n';
 assert.throws(()=>verify139(v),/Noncanonical or oversized archive encoding|Bounded archive encoding required/);
});
test('v7.139 rejects forged original transport signature',()=>{
 const v=fixture139();const e=v.entries[1].evidence;e.attestations[0].signature=e.attestations[1].signature;
 assert.throws(()=>verify139(v),/Invalid transport signature/);
});
test('v7.139 rejects contradictory external observations',()=>{
 const v=fixture139();v.external_observations=['0','1'].map(x=>({attestation_id:'offline-transport-00000001',attestation_sha256:x.repeat(64)}));
 assert.throws(()=>verify139(v),/Historical transport split view/);
});
test('v7.139 rejects conflicting external observation',()=>{
 const v=fixture139();v.external_observations=[{attestation_id:'offline-transport-00000002',attestation_sha256:'0'.repeat(64)}];
 assert.throws(()=>verify139(v),/Conflicting external transport observation/);
});
test('v7.139 rejects injected ledger authority',()=>{
 const v=fixture139();v.entries[0].release_approved=true;assert.throws(()=>verify139(v),/Unexpected ledger record fields/);
});


const {FILE:FILE140,LOCK:LOCK140,snapshotText:raw140,recover:recover140,commit:commit140}=
 require('./github-proof-v7140-atomic-transport-ledger.cjs');
function storage140(fn){
 const v=fixture139(),directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7140-'));
 const trust={external_attestation_pins:v.external_attestation_pins,
  external_witness_rosters:v.external_witness_rosters,external_observations:v.external_observations};
 const previous_pins={...v.pins,head_sha256:digest139(v.entries[0])};
 const previous_snapshot_sha256=sha(raw140(v.entries.slice(0,1)));
 const expected_snapshot_sha256=sha(raw140(v.entries));
 const initial={directory,entries:v.entries.slice(0,1),pins:previous_pins,trust,
  expected_snapshot_sha256:previous_snapshot_sha256};
 const next={directory,entries:v.entries,pins:v.pins,trust,previous_pins,
  previous_snapshot_sha256,expected_snapshot_sha256};
 try{return fn({directory,initial,next,file:path.join(directory,FILE140),lock:path.join(directory,LOCK140)});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
test('v7.140 atomically commits first entry and one immutable append, replays original signatures',()=>storage140(v=>{
 commit140(v.initial);const r=commit140(v.next),s=recover140(v.next);
 assert.equal(r.attestation_count,2);assert.equal(s.verified.attestation_count,2);
 assert.equal(s.snapshot_sha256,v.next.expected_snapshot_sha256);
 assert.equal(s.lock_present,false);assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
}));
test('v7.140 requires independent next snapshot pin before touching storage',()=>storage140(v=>{
 delete v.initial.expected_snapshot_sha256;assert.throws(()=>commit140(v.initial),/Independent exact snapshot SHA/);
 assert.equal(fs.existsSync(v.file),false);assert.equal(fs.existsSync(v.lock),false);
}));
test('v7.140 refuses wrong next snapshot pin',()=>storage140(v=>{
 v.initial.expected_snapshot_sha256='0'.repeat(64);assert.throws(()=>commit140(v.initial),/differs from independent SHA/);
 assert.equal(fs.existsSync(v.file),false);
}));
test('v7.140 refuses existing lock and preserves it byte for byte',()=>storage140(v=>{
 fs.writeFileSync(v.lock,'unresolved crash');
 assert.throws(()=>commit140(v.initial),{code:'EEXIST'});
 assert.equal(fs.readFileSync(v.lock,'utf8'),'unresolved crash');
}));
test('v7.140 never promotes orphan temporary file to committed state',()=>storage140(v=>{
 const orphan=path.join(v.directory,'.transport-orphan.tmp');fs.writeFileSync(orphan,raw140(v.initial.entries));
 assert.throws(()=>recover140(v.initial),/Missing committed transport snapshot/);
 assert.equal(fs.existsSync(v.file),false);assert.ok(fs.existsSync(orphan));
}));
test('v7.140 read-only recovery reports and retains unresolved crash lock',()=>storage140(v=>{
 commit140(v.initial);fs.writeFileSync(v.lock,'crash');
 const s=recover140(v.initial);assert.equal(s.lock_present,true);assert.equal(s.authorization,'DENY');
 assert.equal(fs.readFileSync(v.lock,'utf8'),'crash');
}));
test('v7.140 rejects rollback to old independently pinned snapshot after append',()=>storage140(v=>{
 commit140(v.initial);commit140(v.next);assert.throws(()=>recover140(v.initial),/differs from independent SHA/);
}));
test('v7.140 requires old snapshot and history pins for append',()=>storage140(v=>{
 commit140(v.initial);delete v.next.previous_snapshot_sha256;
 assert.throws(()=>commit140(v.next),/Independent previous snapshot and ledger pins/);
 assert.ok(fs.existsSync(v.lock));assert.equal(sha(fs.readFileSync(v.file)),v.initial.expected_snapshot_sha256);
}));
test('v7.140 rejects missing committed predecessor rather than recreating it',()=>storage140(v=>{
 assert.throws(()=>commit140(v.next),/Missing committed predecessor snapshot/);
 assert.ok(fs.existsSync(v.lock));assert.equal(fs.existsSync(v.file),false);
}));
test('v7.140 refuses initial multi-entry write',()=>storage140(v=>{
 delete v.next.previous_pins;delete v.next.previous_snapshot_sha256;
 assert.throws(()=>commit140(v.next),/exactly one entry/);assert.ok(fs.existsSync(v.lock));
}));
test('v7.140 refuses stale append with no new entry',()=>storage140(v=>{
 commit140(v.initial);assert.throws(()=>commit140({...v.initial,previous_pins:v.initial.pins,
  previous_snapshot_sha256:v.initial.expected_snapshot_sha256}),/Exactly one transport attestation append/);
 assert.ok(fs.existsSync(v.lock));
}));
test('v7.140 refuses corrupted committed bytes',()=>storage140(v=>{
 commit140(v.initial);fs.appendFileSync(v.file,' ');
 assert.throws(()=>recover140(v.initial),/differs from independent SHA/);
}));
test('v7.140 rejects repinned non-exact JSON bytes',()=>storage140(v=>{
 commit140(v.initial);fs.appendFileSync(v.file,' ');
 assert.throws(()=>recover140({...v.initial,expected_snapshot_sha256:sha(fs.readFileSync(v.file))}),/Non-exact transport snapshot encoding/);
}));
test('v7.140 refuses symlink committed snapshot',()=>storage140(v=>{
 const target=path.join(v.directory,'target.json');fs.writeFileSync(target,raw140(v.initial.entries));fs.symlinkSync(target,v.file);
 assert.throws(()=>recover140(v.initial),/Invalid transport storage file/);
}));
test('v7.140 refuses hardlinked committed snapshot',()=>storage140(v=>{
 commit140(v.initial);fs.linkSync(v.file,path.join(v.directory,'alias.json'));
 assert.throws(()=>recover140(v.initial),/Invalid transport storage file/);
}));
test('v7.140 rejects changed external historical floor on append',()=>storage140(v=>{
 commit140(v.initial);v.next.pins={...v.next.pins,floor_sequence:2,floor_sha256:v.next.pins.head_sha256};
 assert.throws(()=>commit140(v.next),/Historical floor sequence changed/);assert.ok(fs.existsSync(v.lock));
}));


const {DOMAIN:DOMAIN141,observeRecovery:observe141,payloadFor:payload141,verifyRecoveryAttestation:verify141}=
 require('./github-proof-v7141-independent-crash-attestation.cjs');
function fixture141(fn,locked=true){
 return storage140(v=>{
  commit140(v.initial);
  if(locked)fs.writeFileSync(v.lock,'unresolved crash');
  const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
  const witnesses=keys.map((k,i)=>({id:'recovery-141-'+(i+1),
   public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
   spki_sha256:fingerprint(k.publicKey)}));
  const external_witness_pins=witnesses.map(w=>w.spki_sha256);
  const external_storage_id='transport-storage-000001',external_recovery_id='crash-recovery-000001';
  const observation=observe141(v.initial);
  const payload=payload141({recovery_id:external_recovery_id,storage_id:external_storage_id,
   observation,witness_pins:external_witness_pins});
  const data=Buffer.concat([Buffer.from(DOMAIN141),Buffer.from(canonical(payload))]);
  const attestations=keys.map((k,i)=>({witness_id:witnesses[i].id,spki_sha256:witnesses[i].spki_sha256,
   signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
  return fn({...v,proof:{...v.initial,external_storage_id,external_recovery_id,external_witness_pins,
   payload,witnesses,attestations,external_recovery_sha256:sha(canonical({payload,attestations})),
   spent_ids:[],external_observations:[]}});
 });
}
test('v7.141 verifies signed recovery observation and retains original quarantine lock',()=>fixture141(v=>{
 const r=verify141(v.proof);assert.equal(r.lock_present,true);assert.equal(r.lock_sha256,sha('unresolved crash'));
 assert.equal(r.independent_witnesses_verified,2);assert.equal(r.lock_clearance_approved,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.equal(fs.readFileSync(v.lock,'utf8'),'unresolved crash');
}));
test('v7.141 verifies signed lock absence without authorizing release',()=>fixture141(v=>{
 const r=verify141(v.proof);assert.equal(r.lock_present,false);assert.equal(r.lock_sha256,null);
 assert.equal(r.lock_clearance_approved,false);
},false));
test('v7.141 rejects changed lock contents',()=>fixture141(v=>{
 fs.writeFileSync(v.lock,'different lock');assert.throws(()=>verify141(v.proof),/payload differs/);
}));
test('v7.141 rejects disappearance of attested lock',()=>fixture141(v=>{
 fs.unlinkSync(v.lock);assert.throws(()=>verify141(v.proof),/payload differs/);
}));
test('v7.141 rejects newly appeared lock',()=>fixture141(v=>{
 fs.writeFileSync(v.lock,'new lock');assert.throws(()=>verify141(v.proof),/payload differs/);
},false));
test('v7.141 rejects oversized lock',()=>fixture141(v=>{
 fs.writeFileSync(v.lock,Buffer.alloc(4097));assert.throws(()=>verify141(v.proof),/oversized recovery lock/);
}));
test('v7.141 rejects symbolic lock',()=>fixture141(v=>{
 fs.unlinkSync(v.lock);fs.symlinkSync(v.file,v.lock);assert.throws(()=>verify141(v.proof),/Invalid or oversized recovery lock/);
}));
test('v7.141 rejects replaced storage identity',()=>fixture141(v=>{
 v.proof.external_storage_id='transport-storage-000002';assert.throws(()=>verify141(v.proof),/payload differs/);
}));
test('v7.141 rejects wrong original snapshot pin',()=>fixture141(v=>{
 v.proof.expected_snapshot_sha256='0'.repeat(64);assert.throws(()=>verify141(v.proof),/differs from independent SHA/);
}));
test('v7.141 rejects replayed recovery ID',()=>fixture141(v=>{
 v.proof.spent_ids.push(v.proof.external_recovery_id);assert.throws(()=>verify141(v.proof),/Recovery ID replay/);
}));
test('v7.141 rejects repeated independent witness key',()=>fixture141(v=>{
 v.proof.external_witness_pins[1]=v.proof.external_witness_pins[0];assert.throws(()=>verify141(v.proof),/Two distinct/);
}));
test('v7.141 rejects historical transport signer as recovery witness',()=>fixture141(v=>{
 const historic=v.initial.entries[0].evidence.witnesses[0];
 v.proof.witnesses[0]={...historic};v.proof.external_witness_pins[0]=historic.spki_sha256;
 v.proof.payload.witness_pins=[...v.proof.external_witness_pins].sort();
 assert.throws(()=>verify141(v.proof),/overlaps historical signer/);
}));
test('v7.141 rejects forged signature',()=>fixture141(v=>{
 v.proof.attestations[0].signature=v.proof.attestations[1].signature;assert.throws(()=>verify141(v.proof),/Invalid recovery signature/);
}));
test('v7.141 rejects substituted external recovery digest',()=>fixture141(v=>{
 v.proof.external_recovery_sha256='0'.repeat(64);assert.throws(()=>verify141(v.proof),/Independent recovery digest mismatch/);
}));
test('v7.141 rejects conflicting externally observed recovery digest',()=>fixture141(v=>{
 v.proof.external_observations=[{recovery_id:v.proof.external_recovery_id,recovery_sha256:'0'.repeat(64)}];
 assert.throws(()=>verify141(v.proof),/Conflicting external recovery observation/);
}));
test('v7.141 rejects recovery split view',()=>fixture141(v=>{
 v.proof.external_observations=['0','1'].map(x=>({recovery_id:v.proof.external_recovery_id,recovery_sha256:x.repeat(64)}));
 assert.throws(()=>verify141(v.proof),/External recovery split view/);
}));
test('v7.141 rejects any injected lock clearance authority',()=>fixture141(v=>{
 v.proof.payload.lock_clearance_approved=true;assert.throws(()=>verify141(v.proof),/payload differs/);
}));


const {GENESIS_SHA256:GENESIS142,entryDigest:digest142,verifyHistoricalRecoveryLedger:verify142}=
 require('./github-proof-v7142-historical-crash-recovery-ledger.cjs');
function archived142(locked,id){
 return fixture141(v=>{
  const keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
  const witnesses=keys.map((k,i)=>({id:'archived-recovery-'+(i+1),
   public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
   spki_sha256:fingerprint(k.publicKey)}));
  const witness_pins=witnesses.map(w=>w.spki_sha256);
  const storage_id=v.proof.external_storage_id;
  const payload=payload141({recovery_id:id,storage_id,observation:observe141(v.initial),witness_pins});
  const data=Buffer.concat([Buffer.from(DOMAIN141),Buffer.from(canonical(payload))]);
  const attestations=keys.map((k,i)=>({witness_id:witnesses[i].id,spki_sha256:witnesses[i].spki_sha256,
   signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
  return {directory:v.directory,evidence:{snapshot_bytes:fs.readFileSync(v.file,'utf8'),
   lock_bytes_base64:locked?fs.readFileSync(v.lock).toString('base64'):null,payload,witnesses,attestations},
   anchor:{storage_id,snapshot_sha256:v.initial.expected_snapshot_sha256,pins:v.initial.pins,
   trust:v.initial.trust,witness_pins,recovery_sha256:sha(canonical({payload,attestations}))}};
 },locked);
}
function fixture142(){
 const a=archived142(true,'crash-recovery-000001'),b=archived142(false,'crash-recovery-000002');
 const entries=[{sequence:1,previous_sha256:GENESIS142,evidence:a.evidence}];
 entries.push({sequence:2,previous_sha256:digest142(entries[0]),evidence:b.evidence});
 return {entries,pins:{genesis_sha256:GENESIS142,head_sha256:digest142(entries[1]),
  floor_sequence:1,floor_sha256:digest142(entries[0])},
  external_recovery_anchors:Object.fromEntries([a,b].map(x=>[x.evidence.payload.recovery_id,x.anchor])),
  external_observations:[],directories:[a.directory,b.directory]};
}
test('v7.142 verifies historical signed lock and no-lock observations after source storage removal',()=>{
 const v=fixture142();assert.ok(v.directories.every(d=>!fs.existsSync(d)));
 const r=verify142(v);assert.equal(r.recovery_count,2);assert.equal(r.recoveries[0].lock_present,true);
 assert.equal(r.recoveries[1].lock_present,false);assert.equal(r.recoveries[0].lock_sha256,sha('unresolved crash'));
 assert.deepEqual(r.historically_locked_storage_ids,['transport-storage-000001']);
 assert.equal(r.current_lock_state_verified,false);assert.equal(r.lock_clearance_approved,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.ok(Object.isFrozen(r.recoveries));
});
test('v7.142 rejects missing independent recovery anchor',()=>{
 const v=fixture142();delete v.external_recovery_anchors['crash-recovery-000002'];assert.throws(()=>verify142(v),/Missing independent recovery anchor/);
});
test('v7.142 rejects changed original snapshot bytes',()=>{
 const v=fixture142();v.entries[0].evidence.snapshot_bytes+=' ';assert.throws(()=>verify142(v),/differs from independent SHA/);
});
test('v7.142 rejects repinned non-exact snapshot encoding',()=>{
 const v=fixture142();const e=v.entries[0].evidence;e.snapshot_bytes+=' ';
 v.external_recovery_anchors['crash-recovery-000001'].snapshot_sha256=sha(e.snapshot_bytes);
 assert.throws(()=>verify142(v),/Non-exact archived transport snapshot encoding/);
});
test('v7.142 rejects erased historical lock observation',()=>{
 const v=fixture142();v.entries[0].evidence.lock_bytes_base64=null;assert.throws(()=>verify142(v),/payload differs/);
});
test('v7.142 rejects substituted historical lock bytes',()=>{
 const v=fixture142();v.entries[0].evidence.lock_bytes_base64=Buffer.from('different lock').toString('base64');
 assert.throws(()=>verify142(v),/payload differs/);
});
test('v7.142 rejects noncanonical historical lock encoding',()=>{
 const v=fixture142();v.entries[0].evidence.lock_bytes_base64+=' ';assert.throws(()=>verify142(v),/Noncanonical archived lock encoding/);
});
test('v7.142 rejects original transport head substitution',()=>{
 const v=fixture142();v.external_recovery_anchors['crash-recovery-000001'].pins.head_sha256='0'.repeat(64);
 assert.throws(()=>verify142(v),/latest transport ledger head mismatch/);
});
test('v7.142 rejects original witness roster substitution',()=>{
 const v=fixture142();v.external_recovery_anchors['crash-recovery-000001'].witness_pins=['0'.repeat(64),'1'.repeat(64)];
 assert.throws(()=>verify142(v),/payload differs/);
});
test('v7.142 rejects forged historical recovery signature',()=>{
 const v=fixture142(),e=v.entries[0].evidence;e.attestations[0].signature=e.attestations[1].signature;
 assert.throws(()=>verify142(v),/Invalid recovery signature/);
});
test('v7.142 rejects replayed original recovery ID',()=>{
 const v=fixture142();v.entries[1].evidence=structuredClone(v.entries[0].evidence);assert.throws(()=>verify142(v),/Historical recovery ID replay/);
});
test('v7.142 rejects reordered recovery history',()=>{
 const v=fixture142();v.entries.reverse();assert.throws(()=>verify142(v),/gap or reordering/);
});
test('v7.142 rejects a broken predecessor',()=>{
 const v=fixture142();v.entries[1].previous_sha256=GENESIS142;assert.throws(()=>verify142(v),/predecessor mismatch/);
});
test('v7.142 rejects rollback below independent floor',()=>{
 const v=fixture142();v.pins.floor_sequence=2;v.pins.floor_sha256=v.pins.head_sha256;
 v.entries.pop();v.pins.head_sha256=digest142(v.entries[0]);assert.throws(()=>verify142(v),/below independent rollback floor/);
});
test('v7.142 rejects substituted external history head',()=>{
 const v=fixture142();v.pins.head_sha256='0'.repeat(64);assert.throws(()=>verify142(v),/latest recovery ledger head mismatch/);
});
test('v7.142 rejects historical external split view',()=>{
 const v=fixture142();v.external_observations=['0','1'].map(x=>({recovery_id:'crash-recovery-000001',recovery_sha256:x.repeat(64)}));
 assert.throws(()=>verify142(v),/Historical recovery split view/);
});
test('v7.142 rejects injected historical lock clearance',()=>{
 const v=fixture142();v.entries[0].evidence.payload.lock_clearance_approved=true;assert.throws(()=>verify142(v),/payload differs/);
});


const {FILE:FILE143,LOCK:LOCK143,snapshotText:raw143,recover:recover143,commit:commit143}=
 require('./github-proof-v7143-atomic-recovery-ledger.cjs');
function storage143(fn){
 const v=fixture142(),directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7143-'));
 const trust={external_recovery_anchors:v.external_recovery_anchors,external_observations:v.external_observations};
 const previous_pins={...v.pins,head_sha256:digest142(v.entries[0])};
 const previous_snapshot_sha256=sha(raw143(v.entries.slice(0,1)));
 const expected_snapshot_sha256=sha(raw143(v.entries));
 const initial={directory,entries:v.entries.slice(0,1),pins:previous_pins,trust,
  expected_snapshot_sha256:previous_snapshot_sha256};
 const next={directory,entries:v.entries,pins:v.pins,trust,previous_pins,
  previous_snapshot_sha256,expected_snapshot_sha256};
 try{return fn({directory,initial,next,file:path.join(directory,FILE143),lock:path.join(directory,LOCK143)});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
test('v7.143 atomically appends original signed recovery and preserves historical quarantine',()=>storage143(v=>{
 commit143(v.initial);const r=commit143(v.next),s=recover143(v.next);
 assert.equal(r.recovery_count,2);assert.equal(s.verified.recovery_count,2);
 assert.deepEqual(s.verified.historically_locked_storage_ids,['transport-storage-000001']);
 assert.equal(s.verified.recoveries[1].lock_present,false);assert.equal(s.lock_present,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
}));
test('v7.143 refuses missing independent new snapshot pin before writing',()=>storage143(v=>{
 delete v.initial.expected_snapshot_sha256;assert.throws(()=>commit143(v.initial),/Independent exact snapshot SHA/);
 assert.equal(fs.existsSync(v.file),false);assert.equal(fs.existsSync(v.lock),false);
}));
test('v7.143 refuses wrong independent new snapshot SHA',()=>storage143(v=>{
 v.initial.expected_snapshot_sha256='0'.repeat(64);assert.throws(()=>commit143(v.initial),/differs from independent SHA/);
 assert.equal(fs.existsSync(v.file),false);
}));
test('v7.143 refuses existing writer lock and preserves bytes',()=>storage143(v=>{
 fs.writeFileSync(v.lock,'unresolved crash');
 assert.throws(()=>commit143(v.initial),{code:'EEXIST'});assert.equal(fs.readFileSync(v.lock,'utf8'),'unresolved crash');
}));
test('v7.143 never promotes orphan temporary snapshot',()=>storage143(v=>{
 const orphan=path.join(v.directory,'.recovery-orphan.tmp');fs.writeFileSync(orphan,raw143(v.initial.entries));
 assert.throws(()=>recover143(v.initial),/Missing committed recovery snapshot/);
 assert.equal(fs.existsSync(v.file),false);assert.ok(fs.existsSync(orphan));
}));
test('v7.143 read-only recovery preserves unresolved writer lock',()=>storage143(v=>{
 commit143(v.initial);fs.writeFileSync(v.lock,'crash');
 const r=recover143(v.initial);assert.equal(r.lock_present,true);assert.equal(r.lock_clearance_approved,false);
 assert.equal(fs.readFileSync(v.lock,'utf8'),'crash');
}));
test('v7.143 refuses old snapshot pin after append',()=>storage143(v=>{
 commit143(v.initial);commit143(v.next);assert.throws(()=>recover143(v.initial),/differs from independent SHA/);
}));
test('v7.143 refuses append without predecessor snapshot anchor',()=>storage143(v=>{
 commit143(v.initial);delete v.next.previous_snapshot_sha256;
 assert.throws(()=>commit143(v.next),/Independent previous snapshot and ledger pins/);
 assert.ok(fs.existsSync(v.lock));assert.equal(sha(fs.readFileSync(v.file)),v.initial.expected_snapshot_sha256);
}));
test('v7.143 refuses missing predecessor instead of recreating history',()=>storage143(v=>{
 assert.throws(()=>commit143(v.next),/Missing committed predecessor snapshot/);
 assert.ok(fs.existsSync(v.lock));assert.equal(fs.existsSync(v.file),false);
}));
test('v7.143 refuses multi-entry genesis write',()=>storage143(v=>{
 delete v.next.previous_pins;delete v.next.previous_snapshot_sha256;
 assert.throws(()=>commit143(v.next),/exactly one entry/);assert.ok(fs.existsSync(v.lock));
}));
test('v7.143 refuses no-op append',()=>storage143(v=>{
 commit143(v.initial);assert.throws(()=>commit143({...v.initial,previous_pins:v.initial.pins,
  previous_snapshot_sha256:v.initial.expected_snapshot_sha256}),/Exactly one recovery attestation append/);
 assert.ok(fs.existsSync(v.lock));
}));
test('v7.143 refuses changed committed bytes',()=>storage143(v=>{
 commit143(v.initial);fs.appendFileSync(v.file,' ');
 assert.throws(()=>recover143(v.initial),/differs from independent SHA/);
}));
test('v7.143 refuses repinned non-exact JSON bytes',()=>storage143(v=>{
 commit143(v.initial);fs.appendFileSync(v.file,' ');
 assert.throws(()=>recover143({...v.initial,expected_snapshot_sha256:sha(fs.readFileSync(v.file))}),/Non-exact recovery snapshot encoding/);
}));
test('v7.143 refuses symbolic link snapshot',()=>storage143(v=>{
 const target=path.join(v.directory,'target.json');fs.writeFileSync(target,raw143(v.initial.entries));fs.symlinkSync(target,v.file);
 assert.throws(()=>recover143(v.initial),/Invalid recovery storage file/);
}));
test('v7.143 refuses hardlinked snapshot',()=>storage143(v=>{
 commit143(v.initial);fs.linkSync(v.file,path.join(v.directory,'alias.json'));
 assert.throws(()=>recover143(v.initial),/Invalid recovery storage file/);
}));
test('v7.143 refuses changed historical rollback floor',()=>storage143(v=>{
 commit143(v.initial);v.next.pins={...v.next.pins,floor_sequence:2,floor_sha256:v.next.pins.head_sha256};
 assert.throws(()=>commit143(v.next),/Historical floor sequence changed/);assert.ok(fs.existsSync(v.lock));
}));
test('v7.143 refuses removed external recovery trust anchor before writing',()=>storage143(v=>{
 delete v.initial.trust.external_recovery_anchors['crash-recovery-000001'];
 assert.throws(()=>commit143(v.initial),/Missing independent recovery anchor/);
 assert.equal(fs.existsSync(v.file),false);assert.equal(fs.existsSync(v.lock),false);
}));


const {HEADER:HEADER144,verifyPortableRecoveryArchive:verify144}=
 require('./github-proof-v7144-portable-historical-recovery-archive.cjs');
function fixture144(){
 return storage143(v=>{
  commit143(v.initial);commit143(v.next);
  const raw=fs.readFileSync(v.file),bytes=Buffer.concat([Buffer.from(HEADER144,'ascii'),raw]);
  return {directory:v.directory,bytes,trust:{expected_archive_sha256:sha(bytes),
   expected_snapshot_sha256:sha(raw),pins:v.next.pins,...v.next.trust}};
 });
}
function repin144(v,inner=false){
 v.trust.expected_archive_sha256=sha(v.bytes);
 if(inner)v.trust.expected_snapshot_sha256=sha(v.bytes.subarray(Buffer.byteLength(HEADER144)));
}
test('v7.144 independently verifies exact portable recovery archive after source deletion',()=>{
 const v=fixture144();assert.equal(fs.existsSync(v.directory),false);
 const r=verify144(v);assert.equal(r.recovery_count,2);assert.equal(r.archive_sha256,v.trust.expected_archive_sha256);
 assert.equal(r.snapshot_sha256,v.trust.expected_snapshot_sha256);
 assert.deepEqual(r.historically_locked_storage_ids,['transport-storage-000001']);
 assert.equal(r.current_lock_state_verified,false);assert.equal(r.lock_clearance_approved,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.ok(Object.isFrozen(r));
});
test('v7.144 rejects missing independent archive anchor',()=>{
 const v=fixture144();delete v.trust.expected_archive_sha256;assert.throws(()=>verify144(v),/Unexpected portable archive fields/);
});
test('v7.144 rejects substituted archive digest',()=>{
 const v=fixture144();v.trust.expected_archive_sha256='0'.repeat(64);assert.throws(()=>verify144(v),/archive differs from independent SHA/);
});
test('v7.144 rejects substituted original snapshot digest',()=>{
 const v=fixture144();v.trust.expected_snapshot_sha256='0'.repeat(64);assert.throws(()=>verify144(v),/snapshot differs from independent SHA/);
});
test('v7.144 rejects modified header even with repinned outer digest',()=>{
 const v=fixture144();v.bytes[0]^=1;repin144(v);assert.throws(()=>verify144(v),/Invalid portable recovery archive header/);
});
test('v7.144 rejects empty body',()=>{
 const v=fixture144();v.bytes=Buffer.from(HEADER144);repin144(v,true);assert.throws(()=>verify144(v),/byte budget exceeded/);
});
test('v7.144 rejects shared memory archive',()=>{
 const v=fixture144();v.bytes=Buffer.from(new SharedArrayBuffer(8));assert.throws(()=>verify144(v),/Ordinary portable archive Buffer required/);
});
test('v7.144 rejects non-exact snapshot despite repinning both digests',()=>{
 const v=fixture144();v.bytes=Buffer.concat([v.bytes,Buffer.from(' ')]);repin144(v,true);
 assert.throws(()=>verify144(v),/Non-exact original recovery snapshot encoding/);
});
test('v7.144 rejects malformed UTF-8 despite repinning both digests',()=>{
 const v=fixture144();v.bytes=Buffer.concat([Buffer.from(HEADER144),Buffer.from([0xc0,0x80])]);repin144(v,true);
 assert.throws(()=>verify144(v),/encoded data was not valid|UTF-8/i);
});
test('v7.144 rejects missing original recovery trust anchor',()=>{
 const v=fixture144();delete v.trust.external_recovery_anchors['crash-recovery-000001'];
 assert.throws(()=>verify144(v),/Missing independent recovery anchor/);
});
test('v7.144 rejects forged original recovery signature despite repinning archive',()=>{
 const v=fixture144(),s=JSON.parse(v.bytes.subarray(Buffer.byteLength(HEADER144)).toString('utf8'));
 s.entries[0].evidence.attestations[0].signature=s.entries[0].evidence.attestations[1].signature;
 v.bytes=Buffer.concat([Buffer.from(HEADER144),Buffer.from(raw143(s.entries))]);repin144(v,true);
 assert.throws(()=>verify144(v),/Invalid recovery signature/);
});
test('v7.144 rejects independent head substitution',()=>{
 const v=fixture144();v.trust.pins.head_sha256='0'.repeat(64);assert.throws(()=>verify144(v),/latest recovery ledger head mismatch/);
});
test('v7.144 rejects rollback floor substitution',()=>{
 const v=fixture144();v.trust.pins.floor_sha256='0'.repeat(64);assert.throws(()=>verify144(v),/rollback floor mismatch/);
});
test('v7.144 rejects injected release authority',()=>{
 const v=fixture144();v.trust.release_approved=true;assert.throws(()=>verify144(v),/Unexpected portable archive fields/);
});


const {DOMAIN:DOMAIN145,payloadFor:payload145,verifyArchiveCustody:verify145}=
 require('./github-proof-v7145-dual-signed-recovery-archive.cjs');
function fixture145(){
 const v=fixture144(),keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const witnesses=keys.map((k,i)=>({id:'archive-custody-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 const external_witness_pins=witnesses.map(w=>w.spki_sha256);
 const external_custody_id='recovery-custody-000001',external_custodian_id='archive-custodian-000001';
 const payload=payload145({custody_id:external_custody_id,custodian_id:external_custodian_id,
  verified:verify144(v),witness_pins:external_witness_pins});
 const data=Buffer.concat([Buffer.from(DOMAIN145),Buffer.from(canonical(payload))]);
 const attestations=keys.map((k,i)=>({witness_id:witnesses[i].id,spki_sha256:witnesses[i].spki_sha256,
  signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 return {...v,witnesses,external_witness_pins,external_custody_id,external_custodian_id,payload,attestations,
  external_custody_sha256:sha(canonical({payload,attestations})),spent_ids:[],external_observations:[]};
}
test('v7.145 verifies two independent custody signatures after original storage deletion',()=>{
 const v=fixture145(),r=verify145(v);assert.equal(fs.existsSync(v.directory),false);
 assert.equal(r.custody_sha256,v.external_custody_sha256);assert.equal(r.independent_witnesses_verified,2);
 assert.deepEqual(r.historically_locked_storage_ids,['transport-storage-000001']);
 assert.equal(r.physical_delivery_verified,false);assert.equal(r.current_lock_state_verified,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
 assert.ok(Object.isFrozen(r));
});
test('v7.145 rejects altered archive bytes',()=>{
 const v=fixture145();v.bytes[0]^=1;assert.throws(()=>verify145(v),/archive differs from independent SHA/);
});
test('v7.145 rejects substituted custodian identity',()=>{
 const v=fixture145();v.external_custodian_id='archive-custodian-000002';assert.throws(()=>verify145(v),/Custody payload differs/);
});
test('v7.145 rejects substituted archive byte count',()=>{
 const v=fixture145();v.payload.archive_byte_count++;assert.throws(()=>verify145(v),/Custody payload differs/);
});
test('v7.145 rejects removed historical quarantine observation',()=>{
 const v=fixture145();v.payload.historically_locked_storage_ids=[];assert.throws(()=>verify145(v),/Custody payload differs/);
});
test('v7.145 rejects replayed custody ID',()=>{
 const v=fixture145();v.spent_ids.push(v.external_custody_id);assert.throws(()=>verify145(v),/Custody ID replay/);
});
test('v7.145 rejects duplicate independent witness key',()=>{
 const v=fixture145();v.external_witness_pins[1]=v.external_witness_pins[0];assert.throws(()=>verify145(v),/Two distinct/);
});
test('v7.145 rejects historical recovery signer as custody witness',()=>{
 const v=fixture145(),s=JSON.parse(v.bytes.subarray(Buffer.byteLength(HEADER144)).toString('utf8'));
 const historic=s.entries[0].evidence.witnesses[0];
 v.witnesses[0]={...historic};v.external_witness_pins[0]=historic.spki_sha256;
 v.payload.witness_pins=[...v.external_witness_pins].sort();assert.throws(()=>verify145(v),/overlaps historical signer/);
});
test('v7.145 rejects repeated witness signature record',()=>{
 const v=fixture145();v.attestations[1]={...v.attestations[0]};assert.throws(()=>verify145(v),/repeated custody signer/);
});
test('v7.145 rejects forged signature',()=>{
 const v=fixture145();v.attestations[0].signature=v.attestations[1].signature;assert.throws(()=>verify145(v),/Invalid custody signature/);
});
test('v7.145 rejects substituted independent custody digest',()=>{
 const v=fixture145();v.external_custody_sha256='0'.repeat(64);assert.throws(()=>verify145(v),/Independent custody digest mismatch/);
});
test('v7.145 rejects conflicting independently observed custody digest',()=>{
 const v=fixture145();v.external_observations=[{custody_id:v.external_custody_id,custody_sha256:'0'.repeat(64)}];
 assert.throws(()=>verify145(v),/Conflicting external custody observation/);
});
test('v7.145 rejects external custody split view',()=>{
 const v=fixture145();v.external_observations=['0','1'].map(x=>({custody_id:v.external_custody_id,custody_sha256:x.repeat(64)}));
 assert.throws(()=>verify145(v),/External custody split view/);
});
test('v7.145 rejects injected lock clearance authority',()=>{
 const v=fixture145();v.payload.lock_clearance_approved=true;assert.throws(()=>verify145(v),/Custody payload differs/);
});
test('v7.145 rejects missing external recovery anchor',()=>{
 const v=fixture145();delete v.trust.external_recovery_anchors['crash-recovery-000001'];assert.throws(()=>verify145(v),/Missing independent recovery anchor/);
});


const {DOMAIN:DOMAIN146,GENESIS_SHA256:GENESIS146,positionFor:position146,entryDigest:digest146,verifyCustodySuccession:verify146}=
 require('./github-proof-v7146-recovery-custody-succession.cjs');
function fixture146({reuseKeys=false,sameCustodian=false}={}){
 const v=fixture144(),verified=verify144(v),entries=[],anchors={};
 let previous=null,previousGroup=null,head=GENESIS146;
 const groups=[];
 function sign146(group,position,role){
  const data=Buffer.concat([Buffer.from(DOMAIN146+role+'\0'),Buffer.from(canonical(position))]);
  return group.keys.map((k,i)=>({witness_id:group.witnesses[i].id,spki_sha256:group.witnesses[i].spki_sha256,
   signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 }
 for(let i=1;i<=2;i++){
  const keys=i===2&&reuseKeys?previousGroup.keys:[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
  const witnesses=keys.map((k,j)=>({id:'succession-'+i+'-'+(j+1),
   public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
   spki_sha256:fingerprint(k.publicKey)}));
  const group={keys,witnesses};groups.push(group);
  const witness_pins=witnesses.map(w=>w.spki_sha256);
  const custody_id='recovery-custody-00000'+i,custodian_id='archive-custodian-00000'+(sameCustodian?1:i);
  const payload=payload145({custody_id,custodian_id,verified,witness_pins});
  const data=Buffer.concat([Buffer.from(DOMAIN145),Buffer.from(canonical(payload))]);
  const attestations=keys.map((k,j)=>({witness_id:witnesses[j].id,spki_sha256:witnesses[j].spki_sha256,
   signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
  const custody_sha256=sha(canonical({payload,attestations}));
  anchors[custody_id]={custodian_id,witness_pins,custody_sha256};
  const current={...payload,custody_sha256};
  const position=position146({sequence:i,previous_sha256:head,current,previous});
  const entry={position,custody:{payload,witnesses,attestations},
   incoming_signatures:sign146(group,position,'INCOMING'),
   outgoing_signatures:previousGroup?sign146(previousGroup,position,'OUTGOING'):[]};
  entries.push(entry);head=digest146(entry);previous=current;previousGroup=group;
 }
 return {...v,entries,pins:{genesis_sha256:GENESIS146,head_sha256:head,floor_sequence:1,floor_sha256:digest146(entries[0])},
  external_custody_anchors:anchors,external_observations:[],groups,sign146};
}
test('v7.146 verifies two historical custodians and four role-separated handoff signatures',()=>{
 const v=fixture146(),r=verify146(v);assert.equal(r.custody_count,2);
 assert.equal(r.custodians[0].outgoing_witnesses_verified,0);
 assert.equal(r.custodians[1].outgoing_witnesses_verified,2);assert.equal(r.custodians[1].incoming_witnesses_verified,2);
 assert.deepEqual(r.historically_locked_storage_ids,['transport-storage-000001']);
 assert.equal(r.physical_delivery_verified,false);assert.equal(r.lock_clearance_approved,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
});
test('v7.146 rejects changed signed position',()=>{
 const v=fixture146();v.entries[1].position.sequence=3;assert.throws(()=>verify146(v),/Succession position differs/);
});
test('v7.146 rejects changed signed predecessor',()=>{
 const v=fixture146();v.entries[1].position.previous_sha256=GENESIS146;assert.throws(()=>verify146(v),/Succession position differs/);
});
test('v7.146 rejects missing outgoing consent',()=>{
 const v=fixture146();v.entries[1].outgoing_signatures=[];assert.throws(()=>verify146(v),/Exactly two OUTGOING/);
});
test('v7.146 rejects missing incoming consent',()=>{
 const v=fixture146();v.entries[1].incoming_signatures.pop();assert.throws(()=>verify146(v),/Exactly two INCOMING/);
});
test('v7.146 rejects forged outgoing consent',()=>{
 const v=fixture146(),s=v.entries[1].outgoing_signatures;s[0].signature=s[1].signature;
 assert.throws(()=>verify146(v),/Invalid OUTGOING succession signature/);
});
test('v7.146 rejects role substitution even with same outgoing keys',()=>{
 const v=fixture146(),e=v.entries[1];e.outgoing_signatures=v.sign146(v.groups[0],e.position,'INCOMING');
 assert.throws(()=>verify146(v),/Invalid OUTGOING succession signature/);
});
test('v7.146 rejects genesis outgoing signatures',()=>{
 const v=fixture146();v.entries[0].outgoing_signatures=v.entries[0].incoming_signatures;
 assert.throws(()=>verify146(v),/Genesis cannot have outgoing signatures/);
});
test('v7.146 rejects reuse of historical custody witness keys despite valid signatures',()=>{
 const v=fixture146({reuseKeys:true});assert.throws(()=>verify146(v),/Historical custody witness key reuse/);
});
test('v7.146 rejects same custodian as successor despite valid signatures',()=>{
 const v=fixture146({sameCustodian:true});assert.throws(()=>verify146(v),/distinct incoming custodian/);
});
test('v7.146 rejects replay of custody record',()=>{
 const v=fixture146();v.entries[1].custody=structuredClone(v.entries[0].custody);
 assert.throws(()=>verify146(v),/Invalid or replayed historical custody ID/);
});
test('v7.146 rejects missing external custody anchor',()=>{
 const v=fixture146();delete v.external_custody_anchors['recovery-custody-000002'];
 assert.throws(()=>verify146(v),/Missing independent custody anchor/);
});
test('v7.146 rejects conflicting independent custody observations',()=>{
 const v=fixture146();v.external_observations=['0','1'].map(x=>({custody_id:'recovery-custody-000001',custody_sha256:x.repeat(64)}));
 assert.throws(()=>verify146(v),/Historical custody split view/);
});
test('v7.146 rejects rollback below independent floor',()=>{
 const v=fixture146();v.pins.floor_sequence=2;v.pins.floor_sha256=v.pins.head_sha256;
 v.entries.pop();v.pins.head_sha256=digest146(v.entries[0]);assert.throws(()=>verify146(v),/below independent rollback floor/);
});
test('v7.146 rejects substituted independent head',()=>{
 const v=fixture146();v.pins.head_sha256='0'.repeat(64);assert.throws(()=>verify146(v),/latest custody succession head mismatch/);
});
test('v7.146 rejects injected clearance authority',()=>{
 const v=fixture146();v.entries[1].position.lock_clearance_approved=true;assert.throws(()=>verify146(v),/Succession position differs/);
});
test('v7.146 rejects a changed archive before succession verification',()=>{
 const v=fixture146();v.bytes[0]^=1;assert.throws(()=>verify146(v),/archive differs from independent SHA/);
});


const {DOMAIN:DOMAIN147,GENESIS_SHA256:GENESIS147,payloadFor:payload147,entryDigest:digest147,verifyRevokedCustodySuccession:verify147}=
 require('./github-proof-v7147-custody-witness-revocation.cjs');
function fixture147(){
 const v=fixture146(),keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const governance_witnesses=keys.map((k,i)=>({id:'revocation-governance-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 const external_governance_pins=governance_witnesses.map(w=>w.spki_sha256);
 const revocations=[],revocation_pins={genesis_sha256:GENESIS147,head_sha256:GENESIS147,floor_sequence:0,floor_sha256:GENESIS147};
 function sign(payload){
  const data=Buffer.concat([Buffer.from(DOMAIN147),Buffer.from(canonical(payload))]);
  return keys.map((k,i)=>({witness_id:governance_witnesses[i].id,spki_sha256:governance_witnesses[i].spki_sha256,
   signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 }
 function add(target,effective_position){
  const payload=payload147({sequence:revocations.length+1,previous_sha256:revocation_pins.head_sha256,
   archive_sha256:v.trust.expected_archive_sha256,target_spki_sha256:target,effective_position,
   prior_position_sha256:effective_position===1?GENESIS146:digest146(v.entries[effective_position-2]),
   governance_pins:external_governance_pins});
  const entry={payload,signatures:sign(payload)};revocations.push(entry);
  revocation_pins.head_sha256=digest147(entry);return entry;
 }
 return {...v,revocations,revocation_pins,governance_witnesses,external_governance_pins,add,sign};
}
test('v7.147 verifies independently pinned empty revocation history',()=>{
 const v=fixture147(),r=verify147(v);assert.equal(r.revocation_count,0);
 assert.equal(r.next_handoff_blocked,false);assert.equal(r.authorization,'DENY');
 assert.equal(r.live_revocation_freshness_verified,false);
});
test('v7.147 preserves earlier signatures and blocks next outgoing handoff',()=>{
 const v=fixture147(),target=v.entries[1].custody.witnesses[0].spki_sha256;v.add(target,3);
 const r=verify147(v);assert.equal(r.custody_count,2);assert.equal(r.revocation_count,1);
 assert.deepEqual(r.blocked_outgoing_keys,[target]);assert.equal(r.next_handoff_blocked,true);
 assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
});
test('v7.147 rejects revoked outgoing signer at effective position',()=>{
 const v=fixture147();v.add(v.entries[0].custody.witnesses[0].spki_sha256,2);
 assert.throws(()=>verify147(v),/Revoked custody witness at effective succession position/);
});
test('v7.147 rejects revoked incoming signer at effective position',()=>{
 const v=fixture147();v.add(v.entries[1].custody.witnesses[0].spki_sha256,2);
 assert.throws(()=>verify147(v),/Revoked custody witness at effective succession position/);
});
test('v7.147 accepts late revocation of retired witness without rewriting history',()=>{
 const v=fixture147();v.add(v.entries[0].custody.witnesses[0].spki_sha256,3);
 assert.equal(verify147(v).next_handoff_blocked,false);
});
test('v7.147 rejects duplicate permanent revocation even when signed',()=>{
 const v=fixture147(),k=v.entries[1].custody.witnesses[0].spki_sha256;v.add(k,3);v.add(k,3);
 assert.throws(()=>verify147(v),/Permanent revocation already recorded/);
});
test('v7.147 rejects backdated effective position regression',()=>{
 const v=fixture147();v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);v.add(v.entries[1].custody.witnesses[1].spki_sha256,2);
 assert.throws(()=>verify147(v),/Revocation effective position regression/);
});
test('v7.147 rejects altered previous succession position',()=>{
 const v=fixture147(),e=v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);
 e.payload.prior_position_sha256=GENESIS146;e.signatures=v.sign(e.payload);
 assert.throws(()=>verify147(v),/Revocation payload differs/);
});
test('v7.147 rejects injected reactivation action even when signed',()=>{
 const v=fixture147(),e=v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);
 e.payload.action='REACTIVATE';e.signatures=v.sign(e.payload);assert.throws(()=>verify147(v),/Revocation payload differs/);
});
test('v7.147 rejects forged governance signature',()=>{
 const v=fixture147(),e=v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);
 e.signatures[0].signature=e.signatures[1].signature;assert.throws(()=>verify147(v),/Invalid governance revocation signature/);
});
test('v7.147 rejects missing governance signature',()=>{
 const v=fixture147(),e=v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);
 e.signatures.pop();assert.throws(()=>verify147(v),/Exactly two governance signatures/);
});
test('v7.147 rejects governance key overlap with historical custody signer',()=>{
 const v=fixture147(),w=v.entries[0].custody.witnesses[0];
 v.governance_witnesses[0]={...w};v.external_governance_pins[0]=w.spki_sha256;
 assert.throws(()=>verify147(v),/Governance overlaps historical signer/);
});
test('v7.147 rejects governance self-revocation',()=>{
 const v=fixture147();v.add(v.external_governance_pins[0],3);
 assert.throws(()=>verify147(v),/Governance self-revocation/);
});
test('v7.147 rejects rollback below independent revocation floor',()=>{
 const v=fixture147();v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);
 v.revocation_pins.floor_sequence=1;v.revocation_pins.floor_sha256=v.revocation_pins.head_sha256;
 v.revocations.pop();v.revocation_pins.head_sha256=GENESIS147;
 assert.throws(()=>verify147(v),/below independent rollback floor/);
});
test('v7.147 rejects substituted latest revocation head',()=>{
 const v=fixture147();v.revocation_pins.head_sha256='0'.repeat(64);
 assert.throws(()=>verify147(v),/latest revocation head mismatch/);
});
test('v7.147 rejects injected clearance authority',()=>{
 const v=fixture147(),e=v.add(v.entries[1].custody.witnesses[0].spki_sha256,3);
 e.payload.lock_clearance_approved=true;e.signatures=v.sign(e.payload);assert.throws(()=>verify147(v),/Revocation payload differs/);
});


const {FILE:FILE148,LOCK:LOCK148,snapshotText:raw148,recover:recover148,commit:commit148}=
 require('./github-proof-v7148-atomic-custody-revocation.cjs');
function storage148(fn){
 const v=fixture147(),directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7148-'));
 const context={bytes:v.bytes,trust:v.trust,entries:v.entries,pins:v.pins,
  external_custody_anchors:v.external_custody_anchors,external_observations:v.external_observations,
  governance_witnesses:v.governance_witnesses,external_governance_pins:v.external_governance_pins};
 const snapshot=revocations=>raw148({archive_sha256:v.trust.expected_archive_sha256,
  governance_pins:v.external_governance_pins,revocations});
 const previous_revocation_pins={...v.revocation_pins},previous_snapshot_sha256=sha(snapshot([]));
 const initial={directory,context,revocations:[],revocation_pins:previous_revocation_pins,
  expected_snapshot_sha256:previous_snapshot_sha256};
 const target=v.entries[1].custody.witnesses[0].spki_sha256;v.add(target,3);
 const next={directory,context,revocations:v.revocations,revocation_pins:{...v.revocation_pins},
  previous_revocation_pins,previous_snapshot_sha256,expected_snapshot_sha256:sha(snapshot(v.revocations))};
 try{return fn({directory,initial,next,target,v,snapshot,file:path.join(directory,FILE148),lock:path.join(directory,LOCK148)});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
test('v7.148 atomically initializes and appends permanent revocation, then independently recovers',()=>storage148(t=>{
 commit148(t.initial);const r=commit148(t.next),s=recover148(t.next);
 assert.equal(r.revocation_count,1);assert.equal(r.next_handoff_blocked,true);
 assert.deepEqual(s.verified.blocked_outgoing_keys,[t.target]);assert.equal(s.lock_present,false);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
}));
test('v7.148 refuses unpinned snapshot before acquiring lock',()=>storage148(t=>{
 delete t.initial.expected_snapshot_sha256;assert.throws(()=>commit148(t.initial),/Independent exact revocation snapshot SHA/);
 assert.equal(fs.existsSync(t.file),false);assert.equal(fs.existsSync(t.lock),false);
}));
test('v7.148 refuses wrong new snapshot pin',()=>storage148(t=>{
 t.initial.expected_snapshot_sha256='0'.repeat(64);assert.throws(()=>commit148(t.initial),/differs from independent SHA/);
}));
test('v7.148 refuses nonempty initialization without predecessor',()=>storage148(t=>{
 delete t.next.previous_revocation_pins;delete t.next.previous_snapshot_sha256;
 assert.throws(()=>commit148(t.next),/independently pinned empty revocation genesis/);
 assert.equal(fs.existsSync(t.file),false);assert.ok(fs.existsSync(t.lock));
}));
test('v7.148 refuses missing predecessor instead of recreating history',()=>storage148(t=>{
 assert.throws(()=>commit148(t.next),/Missing committed revocation predecessor/);assert.ok(fs.existsSync(t.lock));
}));
test('v7.148 preserves existing crash lock',()=>storage148(t=>{
 fs.writeFileSync(t.lock,'crash');assert.throws(()=>commit148(t.initial),{code:'EEXIST'});
 assert.equal(fs.readFileSync(t.lock,'utf8'),'crash');
}));
test('v7.148 never promotes temporary revocation snapshot',()=>storage148(t=>{
 const orphan=path.join(t.directory,'.revocations-orphan.tmp');fs.writeFileSync(orphan,t.snapshot([]));
 assert.throws(()=>recover148(t.initial),/Missing committed revocation snapshot/);
 assert.ok(fs.existsSync(orphan));assert.equal(fs.existsSync(t.file),false);
}));
test('v7.148 recovers read-only without removing existing lock',()=>storage148(t=>{
 commit148(t.initial);fs.writeFileSync(t.lock,'crash');const r=recover148(t.initial);
 assert.equal(r.lock_present,true);assert.equal(r.lock_clearance_approved,false);assert.equal(fs.readFileSync(t.lock,'utf8'),'crash');
}));
test('v7.148 refuses old pinned snapshot after append',()=>storage148(t=>{
 commit148(t.initial);commit148(t.next);assert.throws(()=>recover148(t.initial),/differs from independent SHA/);
}));
test('v7.148 refuses missing prior snapshot anchor and retains quarantine',()=>storage148(t=>{
 commit148(t.initial);delete t.next.previous_snapshot_sha256;
 assert.throws(()=>commit148(t.next),/Independent predecessor revocation anchors/);
 assert.ok(fs.existsSync(t.lock));assert.equal(sha(fs.readFileSync(t.file)),t.initial.expected_snapshot_sha256);
}));
test('v7.148 refuses no-op append',()=>storage148(t=>{
 commit148(t.initial);assert.throws(()=>commit148({...t.initial,previous_revocation_pins:t.initial.revocation_pins,
  previous_snapshot_sha256:t.initial.expected_snapshot_sha256}),/Exactly one revocation append/);
 assert.ok(fs.existsSync(t.lock));
}));
test('v7.148 refuses modified snapshot even if syntactically valid',()=>storage148(t=>{
 commit148(t.initial);fs.appendFileSync(t.file,' ');assert.throws(()=>recover148(t.initial),/differs from independent SHA/);
}));
test('v7.148 refuses repinned non-exact JSON',()=>storage148(t=>{
 commit148(t.initial);fs.appendFileSync(t.file,' ');
 assert.throws(()=>recover148({...t.initial,expected_snapshot_sha256:sha(fs.readFileSync(t.file))}),/Non-exact revocation snapshot encoding/);
}));
test('v7.148 refuses symbolic snapshot link',()=>storage148(t=>{
 const target=path.join(t.directory,'target');fs.writeFileSync(target,t.snapshot([]));fs.symlinkSync(target,t.file);
 assert.throws(()=>recover148(t.initial),/Invalid revocation storage file/);
}));
test('v7.148 refuses hardlinked snapshot',()=>storage148(t=>{
 commit148(t.initial);fs.linkSync(t.file,path.join(t.directory,'alias'));assert.throws(()=>recover148(t.initial),/Invalid revocation storage file/);
}));
test('v7.148 accepts independently advanced rollback floor',()=>storage148(t=>{
 commit148(t.initial);t.next.revocation_pins.floor_sequence=1;t.next.revocation_pins.floor_sha256=t.next.revocation_pins.head_sha256;
 commit148(t.next);assert.equal(recover148(t.next).verified.revocation_floor_sequence,1);
}));
test('v7.148 refuses archive identity substitution during recovery',()=>storage148(t=>{
 commit148(t.initial);const context={...t.initial.context,trust:{...t.initial.context.trust,expected_archive_sha256:'0'.repeat(64)}};
 assert.throws(()=>recover148({...t.initial,context}),/archive identity mismatch/);
}));
test('v7.148 refuses governance identity substitution during recovery',()=>storage148(t=>{
 commit148(t.initial);const context={...t.initial.context,external_governance_pins:['0'.repeat(64),'1'.repeat(64)]};
 assert.throws(()=>recover148({...t.initial,context}),/governance identity mismatch/);
}));


const {HEADER:HEADER149,FRAME_BYTES:FRAME149,packArchive:pack149,verifyPortableRevocationArchive:verify149}=
 require('./github-proof-v7149-portable-revocation-archive.cjs');
function fixture149(){
 return storage148(t=>{
  commit148(t.initial);commit148(t.next);
  const c=t.next.context,archive_bytes=c.bytes,succession_bytes=Buffer.from(JSON.stringify(c.entries)),
   revocation_snapshot_bytes=fs.readFileSync(t.file);
  const parts={archive_bytes,succession_bytes,revocation_snapshot_bytes},bytes=pack149(parts);
  const trust={expected_bundle_sha256:sha(bytes),expected_succession_sha256:sha(succession_bytes),
   expected_revocation_snapshot_sha256:t.next.expected_snapshot_sha256,archive_trust:c.trust,
   succession_pins:c.pins,external_custody_anchors:c.external_custody_anchors,
   external_observations:c.external_observations,revocation_pins:t.next.revocation_pins,
   governance_witnesses:c.governance_witnesses,external_governance_pins:c.external_governance_pins};
  return {bytes,trust,parts,directory:t.directory,target:t.target};
 });
}
function repack149(v){
 v.bytes=pack149(v.parts);v.trust.expected_bundle_sha256=sha(v.bytes);
 v.trust.expected_succession_sha256=sha(v.parts.succession_bytes);
 v.trust.expected_revocation_snapshot_sha256=sha(v.parts.revocation_snapshot_bytes);
}
test('v7.149 verifies original archive, custody succession and permanent revocation after source deletion',()=>{
 const v=fixture149(),r=verify149(v);
 assert.equal(fs.existsSync(v.directory),false);assert.equal(r.revocation_count,1);assert.equal(r.custody_count,2);
 assert.deepEqual(r.blocked_outgoing_keys,[v.target]);assert.equal(r.next_handoff_blocked,true);
 assert.deepEqual(r.historically_locked_storage_ids,['transport-storage-000001']);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
 assert.equal(r.live_revocation_freshness_verified,false);assert.ok(Object.isFrozen(r));
});
test('v7.149 rejects missing external bundle anchor',()=>{
 const v=fixture149();delete v.trust.expected_bundle_sha256;assert.throws(()=>verify149(v),/Unexpected revocation archive fields/);
});
test('v7.149 rejects modified exact bundle bytes',()=>{
 const v=fixture149();v.bytes[v.bytes.length-1]^=1;assert.throws(()=>verify149(v),/bundle differs from independent SHA/);
});
test('v7.149 rejects bad header even when repinned',()=>{
 const v=fixture149();v.bytes[0]^=1;v.trust.expected_bundle_sha256=sha(v.bytes);
 assert.throws(()=>verify149(v),/Invalid portable revocation archive header/);
});
test('v7.149 rejects truncated frame even when repinned',()=>{
 const v=fixture149();v.bytes=v.bytes.subarray(0,v.bytes.length-1);v.trust.expected_bundle_sha256=sha(v.bytes);
 assert.throws(()=>verify149(v),/frame length mismatch/);
});
test('v7.149 rejects trailing bytes even when repinned',()=>{
 const v=fixture149();v.bytes=Buffer.concat([v.bytes,Buffer.from([0])]);v.trust.expected_bundle_sha256=sha(v.bytes);
 assert.throws(()=>verify149(v),/frame length mismatch/);
});
test('v7.149 rejects oversized declared component before parsing',()=>{
 const v=fixture149();v.bytes.writeUInt32BE(0xffffffff,Buffer.byteLength(HEADER149));v.trust.expected_bundle_sha256=sha(v.bytes);
 assert.throws(()=>verify149(v),/component byte budget exceeded/);
});
test('v7.149 rejects shared-memory input',()=>{
 const v=fixture149();v.bytes=Buffer.from(new SharedArrayBuffer(8));assert.throws(()=>verify149(v),/Ordinary portable revocation archive Buffer/);
});
test('v7.149 rejects substituted independent succession digest',()=>{
 const v=fixture149();v.trust.expected_succession_sha256='0'.repeat(64);assert.throws(()=>verify149(v),/Succession bytes differ/);
});
test('v7.149 rejects substituted independent revocation snapshot digest',()=>{
 const v=fixture149();v.trust.expected_revocation_snapshot_sha256='0'.repeat(64);assert.throws(()=>verify149(v),/Revocation snapshot differs/);
});
test('v7.149 rejects non-exact succession encoding even when repinned',()=>{
 const v=fixture149();v.parts.succession_bytes=Buffer.concat([v.parts.succession_bytes,Buffer.from(' ')]);
 repack149(v);assert.throws(()=>verify149(v),/Non-exact revocation archive JSON/);
});
test('v7.149 rejects malformed UTF-8 before JSON parsing',()=>{
 const v=fixture149();v.parts.revocation_snapshot_bytes=Buffer.from([0xc0,0x80]);repack149(v);
 assert.throws(()=>verify149(v),/encoded data was not valid|UTF-8/i);
});
test('v7.149 rejects revocation removal even when outer and snapshot hashes are repinned',()=>{
 const v=fixture149(),s=JSON.parse(v.parts.revocation_snapshot_bytes.toString('utf8'));s.revocations=[];
 v.parts.revocation_snapshot_bytes=Buffer.from(raw148(s));repack149(v);
 assert.throws(()=>verify149(v),/latest revocation head mismatch/);
});
test('v7.149 rejects forged revocation signature even when component hashes are repinned',()=>{
 const v=fixture149(),s=JSON.parse(v.parts.revocation_snapshot_bytes.toString('utf8'));
 s.revocations[0].signatures[0].signature=s.revocations[0].signatures[1].signature;
 v.parts.revocation_snapshot_bytes=Buffer.from(raw148(s));repack149(v);
 assert.throws(()=>verify149(v),/Invalid governance revocation signature/);
});
test('v7.149 rejects replaced archive identity inside original snapshot',()=>{
 const v=fixture149(),s=JSON.parse(v.parts.revocation_snapshot_bytes.toString('utf8'));s.archive_sha256='0'.repeat(64);
 v.parts.revocation_snapshot_bytes=Buffer.from(raw148(s));repack149(v);
 assert.throws(()=>verify149(v),/Archived revocation archive identity mismatch/);
});
test('v7.149 rejects missing original custody anchor',()=>{
 const v=fixture149();delete v.trust.external_custody_anchors['recovery-custody-000002'];
 assert.throws(()=>verify149(v),/Missing independent custody anchor/);
});
test('v7.149 rejects injected release authority',()=>{
 const v=fixture149();v.trust.release_approved=true;assert.throws(()=>verify149(v),/Unexpected revocation archive fields/);
});


const {DOMAIN:DOMAIN150,GENESIS_SHA256:GENESIS150,payloadFor:payload150,verifyGovernanceCheckpoint:verify150}=
 require('./github-proof-v7150-governance-archive-checkpoint.cjs');
function fixture150(){
 const v=fixture149(),verified=verify149(v),keys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
 const witnesses=keys.map((k,i)=>({id:'checkpoint-witness-'+(i+1),
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey)}));
 const external_witness_pins=witnesses.map(w=>w.spki_sha256);
 function sign(payload){
  const data=Buffer.concat([Buffer.from(DOMAIN150),Buffer.from(canonical(payload))]);
  return keys.map((k,i)=>({witness_id:witnesses[i].id,spki_sha256:witnesses[i].spki_sha256,
   signature:crypto.sign(null,data,k.privateKey).toString('base64url')}));
 }
 const out={...v,witnesses,external_witness_pins,external_checkpoint_id:'governance-checkpoint-000001',
  external_sequence:1,external_prior:null,spent_ids:[],external_observations:[]};
 function seal(){
  out.payload=payload150({checkpoint_id:out.external_checkpoint_id,sequence:out.external_sequence,
   previous_checkpoint_sha256:out.external_prior?out.external_prior.checkpoint_sha256:GENESIS150,
   verified,witness_pins:out.external_witness_pins});
  out.attestations=sign(out.payload);out.external_checkpoint_sha256=sha(canonical({payload:out.payload,attestations:out.attestations}));
 }
 seal();
 function advance(){
  const p=verify150(out);
  out.external_prior={sequence:p.sequence,checkpoint_sha256:p.checkpoint_sha256,archive_sha256:p.archive_sha256,
   custody_count:p.custody_count,revocation_count:p.revocation_count,
   succession_head_sha256:p.succession_head_sha256,revocation_head_sha256:p.revocation_head_sha256};
  out.trust.succession_pins={...out.trust.succession_pins,floor_sequence:p.custody_count,floor_sha256:p.succession_head_sha256};
  out.trust.revocation_pins={...out.trust.revocation_pins,floor_sequence:p.revocation_count,floor_sha256:p.revocation_head_sha256};
  out.spent_ids.push(p.checkpoint_id);
  out.external_observations.push({checkpoint_id:p.checkpoint_id,sequence:p.sequence,checkpoint_sha256:p.checkpoint_sha256});
  out.external_sequence++;out.external_checkpoint_id='governance-checkpoint-000002';seal();
 }
 return Object.assign(out,{advance,seal,sign});
}
test('v7.150 verifies two independent checkpoint signatures and preserved revocation block',()=>{
 const v=fixture150(),r=verify150(v);assert.equal(r.independent_witnesses_verified,2);
 assert.equal(r.next_handoff_blocked,true);assert.equal(r.sequence,1);
 assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);assert.equal(r.lock_clearance_approved,false);
 assert.equal(r.live_publication_verified,false);assert.equal(r.live_revocation_freshness_verified,false);
});
test('v7.150 verifies anchored checkpoint succession with unchanged original histories',()=>{
 const v=fixture150();v.advance();const r=verify150(v);assert.equal(r.sequence,2);
 assert.equal(r.previous_checkpoint_sha256,v.external_prior.checkpoint_sha256);
 assert.equal(r.historical_predecessor_anchored,true);
});
test('v7.150 rejects missing non-genesis predecessor',()=>{
 const v=fixture150();v.advance();v.external_prior=null;assert.throws(()=>verify150(v),/Plain checkpoint record/);
});
test('v7.150 rejects changed predecessor archive identity',()=>{
 const v=fixture150();v.advance();v.external_prior.archive_sha256='0'.repeat(64);assert.throws(()=>verify150(v),/archive identity changed/);
});
test('v7.150 rejects custody count rollback',()=>{
 const v=fixture150();v.advance();v.external_prior.custody_count++;assert.throws(()=>verify150(v),/Custody history rollback/);
});
test('v7.150 rejects revocation count rollback',()=>{
 const v=fixture150();v.advance();v.external_prior.revocation_count++;assert.throws(()=>verify150(v),/Revocation history rollback/);
});
test('v7.150 rejects prior custody head not proven by current floor',()=>{
 const v=fixture150();v.advance();v.external_prior.succession_head_sha256='0'.repeat(64);
 assert.throws(()=>verify150(v),/Previous custody head must be the verified floor/);
});
test('v7.150 rejects prior revocation head not proven by current floor',()=>{
 const v=fixture150();v.advance();v.external_prior.revocation_head_sha256='0'.repeat(64);
 assert.throws(()=>verify150(v),/Previous revocation head must be the verified floor/);
});
test('v7.150 rejects replaced checkpoint sequence',()=>{
 const v=fixture150();v.external_sequence=2;assert.throws(()=>verify150(v),/Plain checkpoint record/);
});
test('v7.150 rejects changed bundle bytes',()=>{
 const v=fixture150();v.bytes[0]^=1;assert.throws(()=>verify150(v),/bundle differs from independent SHA/);
});
test('v7.150 rejects replayed checkpoint ID',()=>{
 const v=fixture150();v.spent_ids.push(v.external_checkpoint_id);assert.throws(()=>verify150(v),/Checkpoint ID replay/);
});
test('v7.150 rejects governance witness overlap',()=>{
 const v=fixture150(),w=v.trust.governance_witnesses[0];v.witnesses[0]={...w};v.external_witness_pins[0]=w.spki_sha256;
 v.seal();assert.throws(()=>verify150(v),/Checkpoint key overlaps historical or governance signer/);
});
test('v7.150 rejects duplicate independent witness key',()=>{
 const v=fixture150();v.external_witness_pins[1]=v.external_witness_pins[0];assert.throws(()=>verify150(v),/Two distinct checkpoint witness pins/);
});
test('v7.150 rejects forged checkpoint signature',()=>{
 const v=fixture150();v.attestations[0].signature=v.attestations[1].signature;assert.throws(()=>verify150(v),/Invalid checkpoint signature/);
});
test('v7.150 rejects substituted independent checkpoint digest',()=>{
 const v=fixture150();v.external_checkpoint_sha256='0'.repeat(64);assert.throws(()=>verify150(v),/Independent checkpoint digest mismatch/);
});
test('v7.150 rejects independently observed sequence equivocation',()=>{
 const v=fixture150();v.external_observations=[{checkpoint_id:'governance-checkpoint-000099',sequence:1,checkpoint_sha256:'0'.repeat(64)}];
 assert.throws(()=>verify150(v),/Conflicting external checkpoint sequence observation/);
});
test('v7.150 rejects conflicting predecessor observation',()=>{
 const v=fixture150();v.advance();v.external_observations[0].checkpoint_sha256='0'.repeat(64);
 assert.throws(()=>verify150(v),/Conflicting independent predecessor observation/);
});
test('v7.150 rejects injected lock clearance even if signed',()=>{
 const v=fixture150();v.payload.lock_clearance_approved=true;v.attestations=v.sign(v.payload);
 assert.throws(()=>verify150(v),/Checkpoint payload differs/);
});


const {GENESIS_SHA256:GENESIS151,verifyHistoricalGovernanceCheckpoints:verify151}=
 require('./github-proof-v7151-historical-governance-checkpoint-ledger.cjs');
function fixture151(){
 const v=fixture150(),entries=[],external_checkpoint_anchors={};
 function save(){
  entries.push({bundle_bytes_base64:v.bytes.toString('base64'),payload:structuredClone(v.payload),
   witnesses:structuredClone(v.witnesses),attestations:structuredClone(v.attestations)});
  external_checkpoint_anchors[v.external_checkpoint_id]={trust:structuredClone(v.trust),
   witness_pins:[...v.external_witness_pins],checkpoint_sha256:v.external_checkpoint_sha256};
 }
 save();const floor=v.external_checkpoint_sha256;v.advance();save();
 return {entries,external_checkpoint_anchors,external_governance_pins:[...v.trust.external_governance_pins],
  external_observations:structuredClone(v.external_observations),
  pins:{genesis_sha256:GENESIS151,head_sha256:v.external_checkpoint_sha256,floor_sequence:1,floor_sha256:floor}};
}
test('v7.151 replays all original checkpoints and preserves outgoing revocation block',()=>{
 const v=fixture151(),r=verify151(v);assert.equal(r.checkpoint_count,2);assert.equal(r.head_sha256,v.pins.head_sha256);
 assert.equal(r.checkpoints[0].independent_witnesses_verified,2);assert.equal(r.checkpoints[1].independent_witnesses_verified,2);
 assert.equal(r.next_handoff_blocked,true);assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.equal(r.lock_clearance_approved,false);assert.equal(r.live_publication_verified,false);assert.equal(r.live_revocation_freshness_verified,false);
 assert.ok(Object.isFrozen(r.checkpoints));assert.ok(Object.isFrozen(r.checkpoints[0]));
});
test('v7.151 rejects missing historical checkpoint anchor',()=>{
 const v=fixture151();delete v.external_checkpoint_anchors[v.entries[0].payload.checkpoint_id];
 assert.throws(()=>verify151(v),/Missing independent checkpoint anchor/);
});
test('v7.151 rejects changed historical signature even with unchanged latest record',()=>{
 const v=fixture151(),e=v.entries[0];e.attestations[0].signature=e.attestations[1].signature;
 assert.throws(()=>verify151(v),/Invalid checkpoint signature/);
});
test('v7.151 rejects historical bundle substitution',()=>{
 const v=fixture151(),e=v.entries[0],b=Buffer.from(e.bundle_bytes_base64,'base64');b[0]^=1;e.bundle_bytes_base64=b.toString('base64');
 assert.throws(()=>verify151(v),/bundle differs from independent SHA/);
});
test('v7.151 rejects noncanonical base64 bundle',()=>{
 const v=fixture151();v.entries[0].bundle_bytes_base64+=' ';assert.throws(()=>verify151(v),/Noncanonical or oversized historical bundle encoding/);
});
test('v7.151 rejects reordered checkpoint history',()=>{
 const v=fixture151();v.entries.reverse();assert.throws(()=>verify151(v),/Checkpoint history gap or reordering/);
});
test('v7.151 rejects replayed historical checkpoint ID',()=>{
 const v=fixture151();v.entries[1]=structuredClone(v.entries[0]);assert.throws(()=>verify151(v),/Invalid or replayed historical checkpoint ID/);
});
test('v7.151 rejects changed historical predecessor',()=>{
 const v=fixture151();v.entries[1].payload.previous_checkpoint_sha256=GENESIS151;assert.throws(()=>verify151(v),/Historical checkpoint predecessor mismatch/);
});
test('v7.151 rejects changed genesis anchor',()=>{
 const v=fixture151();v.pins.genesis_sha256='0'.repeat(64);assert.throws(()=>verify151(v),/Independent checkpoint genesis mismatch/);
});
test('v7.151 rejects history truncation below independently trusted floor',()=>{
 const v=fixture151();v.pins.floor_sequence=2;v.pins.floor_sha256=v.pins.head_sha256;v.entries.pop();v.pins.head_sha256=v.external_checkpoint_anchors[v.entries[0].payload.checkpoint_id].checkpoint_sha256;
 assert.throws(()=>verify151(v),/below independent rollback floor/);
});
test('v7.151 rejects substituted latest checkpoint head',()=>{
 const v=fixture151();v.pins.head_sha256='0'.repeat(64);assert.throws(()=>verify151(v),/Independent latest checkpoint head mismatch/);
});
test('v7.151 rejects substituted rollback floor',()=>{
 const v=fixture151();v.pins.floor_sha256='0'.repeat(64);assert.throws(()=>verify151(v),/Independent checkpoint rollback floor mismatch/);
});
test('v7.151 rejects an independently observed newer checkpoint',()=>{
 const v=fixture151();v.external_observations.push({checkpoint_id:'governance-checkpoint-000003',sequence:3,checkpoint_sha256:'1'.repeat(64)});
 assert.throws(()=>verify151(v),/Independent observation ahead of checkpoint history/);
});
test('v7.151 rejects contradictory independent sequence observations',()=>{
 const v=fixture151();v.external_observations.push({checkpoint_id:'governance-checkpoint-000099',sequence:1,checkpoint_sha256:'1'.repeat(64)});
 assert.throws(()=>verify151(v),/Historical checkpoint sequence split view/);
});
test('v7.151 rejects governance roster changes between checkpoints',()=>{
 const v=fixture151(),a=v.external_checkpoint_anchors[v.entries[1].payload.checkpoint_id];
 a.trust.external_governance_pins=['0'.repeat(64),'1'.repeat(64)];assert.throws(()=>verify151(v),/Historical governance roster changed/);
});
test('v7.151 rejects loss of prior revocation prefix anchor',()=>{
 const v=fixture151(),a=v.external_checkpoint_anchors[v.entries[1].payload.checkpoint_id];
 a.trust.revocation_pins.floor_sequence=0;a.trust.revocation_pins.floor_sha256=GENESIS147;
 assert.throws(()=>verify151(v),/Previous revocation count must be the verified floor/);
});
test('v7.151 rejects loss of prior custody prefix anchor',()=>{
 const v=fixture151(),a=v.external_checkpoint_anchors[v.entries[1].payload.checkpoint_id];
 a.trust.succession_pins.floor_sequence=1;
 a.trust.succession_pins.floor_sha256=v.external_checkpoint_anchors[v.entries[0].payload.checkpoint_id].trust.succession_pins.floor_sha256;
 assert.throws(()=>verify151(v),/Previous custody count must be the verified floor/);
});
test('v7.151 rejects injected clearance authority in historical checkpoint',()=>{
 const v=fixture151();v.entries[0].payload.lock_clearance_approved=true;assert.throws(()=>verify151(v),/Checkpoint payload differs/);
});


const {FILE:FILE152,LOCK:LOCK152,snapshotText:raw152,recover:recover152,commit:commit152}=
 require('./github-proof-v7152-atomic-governance-checkpoint-storage.cjs');
function storage152(fn){
 const v=fixture151(),directory=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-7152-'));
 const context={external_checkpoint_anchors:v.external_checkpoint_anchors,
  external_governance_pins:v.external_governance_pins,external_observations:v.external_observations};
 const previous_pins={...v.pins,head_sha256:v.pins.floor_sha256};
 const previous_snapshot_sha256=sha(raw152(v.entries.slice(0,1)));
 const initial={directory,entries:v.entries.slice(0,1),pins:previous_pins,
  context:{...context,external_observations:context.external_observations.filter(o=>o.sequence===1)},
  expected_snapshot_sha256:previous_snapshot_sha256};
 const next={directory,entries:v.entries,pins:v.pins,context,previous_pins,
  previous_snapshot_sha256,expected_snapshot_sha256:sha(raw152(v.entries))};
 try{return fn({directory,initial,next,file:path.join(directory,FILE152),lock:path.join(directory,LOCK152)});}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
test('v7.152 atomically appends historical checkpoint and recovers original revocation block',()=>storage152(t=>{
 commit152(t.initial);const r=commit152(t.next),s=recover152(t.next);
 assert.equal(r.checkpoint_count,2);assert.equal(r.next_handoff_blocked,true);assert.equal(s.verified.checkpoint_count,2);
 assert.equal(s.lock_present,false);assert.equal(r.authorization,'DENY');assert.equal(r.release_approved,false);
 assert.equal(r.lock_clearance_approved,false);
}));
test('v7.152 accepts independent newer observation during append without skipping latest verification',()=>storage152(t=>{
 commit152(t.initial);const e=t.next.entries[1],a=t.next.context.external_checkpoint_anchors[e.payload.checkpoint_id];
 t.next.context.external_observations.push({checkpoint_id:e.payload.checkpoint_id,sequence:2,checkpoint_sha256:a.checkpoint_sha256});
 assert.equal(commit152(t.next).checkpoint_count,2);
 assert.throws(()=>recover152({...t.initial,context:t.next.context}),/differs from independent SHA/);
}));
test('v7.152 refuses future independent observation before acquiring lock',()=>storage152(t=>{
 t.next.context.external_observations.push({checkpoint_id:'governance-checkpoint-000003',sequence:3,checkpoint_sha256:'1'.repeat(64)});
 assert.throws(()=>commit152(t.next),/Independent observation ahead of checkpoint history/);
 assert.equal(fs.existsSync(t.lock),false);
}));
test('v7.152 refuses missing independent snapshot SHA',()=>storage152(t=>{
 delete t.initial.expected_snapshot_sha256;assert.throws(()=>commit152(t.initial),/Independent exact checkpoint snapshot SHA/);
 assert.equal(fs.existsSync(t.file),false);assert.equal(fs.existsSync(t.lock),false);
}));
test('v7.152 refuses wrong new snapshot SHA',()=>storage152(t=>{
 t.initial.expected_snapshot_sha256='0'.repeat(64);assert.throws(()=>commit152(t.initial),/differs from independent SHA/);
}));
test('v7.152 preserves existing crash lock',()=>storage152(t=>{
 fs.writeFileSync(t.lock,'crash');assert.throws(()=>commit152(t.initial),{code:'EEXIST'});
 assert.equal(fs.readFileSync(t.lock,'utf8'),'crash');
}));
test('v7.152 never promotes orphan temporary checkpoint snapshot',()=>storage152(t=>{
 const orphan=path.join(t.directory,'.checkpoints-orphan.tmp');fs.writeFileSync(orphan,raw152(t.initial.entries));
 assert.throws(()=>recover152(t.initial),/Missing committed checkpoint snapshot/);
 assert.equal(fs.existsSync(t.file),false);assert.ok(fs.existsSync(orphan));
}));
test('v7.152 read-only recovery preserves unresolved crash lock',()=>storage152(t=>{
 commit152(t.initial);fs.writeFileSync(t.lock,'crash');const r=recover152(t.initial);
 assert.equal(r.lock_present,true);assert.equal(r.lock_clearance_approved,false);assert.equal(fs.readFileSync(t.lock,'utf8'),'crash');
}));
test('v7.152 rejects old snapshot anchor after append',()=>storage152(t=>{
 commit152(t.initial);commit152(t.next);assert.throws(()=>recover152(t.initial),/differs from independent SHA/);
}));
test('v7.152 refuses missing independent predecessor and retains lock',()=>storage152(t=>{
 commit152(t.initial);delete t.next.previous_snapshot_sha256;
 assert.throws(()=>commit152(t.next),/Independent predecessor checkpoint anchors/);
 assert.ok(fs.existsSync(t.lock));assert.equal(sha(fs.readFileSync(t.file)),t.initial.expected_snapshot_sha256);
}));
test('v7.152 refuses missing predecessor instead of recreating history',()=>storage152(t=>{
 assert.throws(()=>commit152(t.next),/Missing committed checkpoint predecessor/);
 assert.ok(fs.existsSync(t.lock));assert.equal(fs.existsSync(t.file),false);
}));
test('v7.152 refuses multi-entry initialization',()=>storage152(t=>{
 delete t.next.previous_pins;delete t.next.previous_snapshot_sha256;
 assert.throws(()=>commit152(t.next),/Initial checkpoint snapshot must contain exactly one entry/);
 assert.ok(fs.existsSync(t.lock));
}));
test('v7.152 refuses no-op append',()=>storage152(t=>{
 commit152(t.initial);assert.throws(()=>commit152({...t.initial,previous_pins:t.initial.pins,
  previous_snapshot_sha256:t.initial.expected_snapshot_sha256}),/Exactly one checkpoint append/);
 assert.ok(fs.existsSync(t.lock));
}));
test('v7.152 rejects altered committed snapshot bytes',()=>storage152(t=>{
 commit152(t.initial);fs.appendFileSync(t.file,' ');assert.throws(()=>recover152(t.initial),/differs from independent SHA/);
}));
test('v7.152 rejects repinned non-exact JSON',()=>storage152(t=>{
 commit152(t.initial);fs.appendFileSync(t.file,' ');
 assert.throws(()=>recover152({...t.initial,expected_snapshot_sha256:sha(fs.readFileSync(t.file))}),/Non-exact checkpoint snapshot encoding/);
}));
test('v7.152 rejects symbolic snapshot link',()=>storage152(t=>{
 const target=path.join(t.directory,'target');fs.writeFileSync(target,raw152(t.initial.entries));fs.symlinkSync(target,t.file);
 assert.throws(()=>recover152(t.initial),/Invalid checkpoint storage file/);
}));
test('v7.152 rejects hardlinked snapshot',()=>storage152(t=>{
 commit152(t.initial);fs.linkSync(t.file,path.join(t.directory,'alias'));assert.throws(()=>recover152(t.initial),/Invalid checkpoint storage file/);
}));
test('v7.152 accepts independently advanced rollback floor',()=>storage152(t=>{
 commit152(t.initial);t.next.pins={...t.next.pins,floor_sequence:2,floor_sha256:t.next.pins.head_sha256};
 commit152(t.next);assert.equal(recover152(t.next).verified.floor_sequence,2);
}));
test('v7.152 refuses missing original checkpoint anchor before writing',()=>storage152(t=>{
 delete t.initial.context.external_checkpoint_anchors[t.initial.entries[0].payload.checkpoint_id];
 assert.throws(()=>commit152(t.initial),/Missing independent checkpoint anchor/);
 assert.equal(fs.existsSync(t.lock),false);
}));
