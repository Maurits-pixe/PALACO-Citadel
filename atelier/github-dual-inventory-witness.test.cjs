'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {entryHash,LIMIT}=require('./github-spent-recovery-register.cjs');
const {DOMAIN:PROPOSAL_DOMAIN}=require('./github-signed-sync-proposal.cjs');
const {DOMAIN,verifyReceipts}=require('./github-dual-sync-receipt.cjs');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {archive}=require('./github-receipt-evidence-archive.cjs');
const {audit}=require('./github-receipt-archive-audit.cjs');
const {verifyChain,auditSignedInventory,DOMAIN:INVENTORY_DOMAIN}=require('./github-signed-receipt-inventory.cjs');
const {verifyWitnesses,DOMAIN:WITNESS_DOMAIN}=require('./github-dual-inventory-witness.cjs');
const keys=Array.from({length:3},()=>crypto.generateKeyPairSync('ed25519'));
const trust=keys.map((k,i)=>({recipientId:'receiver-'+i,
 publicKeyPem:k.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(k.publicKey.export({format:'der',type:'spki'})),status:'ACTIVE'}));
const proposer={proposerId:'sync-proposer',publicKeyPem:keys[2].publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(keys[2].publicKey.export({format:'der',type:'spki'}))};
function record(n,previous,letter){
 const v={schema:'palaco.citadel.atelier.spent-recovery-review/1',sequence:n,
 decision_id:letter.repeat(64),assessment_sha256:'a'.repeat(64),
 reviewer_ids:['reviewer-one','reviewer-two'],previous_sha256:previous,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,limitation:LIMIT};
 v.entry_sha256=entryHash(v);return v;
}
const a=record(1,null,'b'),b=record(2,a.entry_sha256,'c');
const snap=(archive,records)=>canonical({schema:'palaco.citadel.atelier.spent-registry-snapshot/1',
 repository:'Maurits-pixe/PALACO-Citadel',archive_id:archive,records,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false});
const sourceBytes=snap('source-archive',[a,b]),destinationBytes=snap('destination-archive',[a]);
const proposalPayload={schema:'palaco.citadel.atelier.signed-sync-proposal/1',
 proposer_id:'sync-proposer',source_archive:'source-archive',destination_archive:'destination-archive',
 source_snapshot_sha256:sha(sourceBytes),destination_snapshot_sha256:sha(destinationBytes),
 source_sequence:2,source_head_sha256:b.entry_sha256,
 destination_sequence:1,destination_head_sha256:a.entry_sha256,
 proposed_head_sha256:b.entry_sha256,missing_record_hashes:[b.entry_sha256],
 proposal_id:'d'.repeat(64),created_at:'2026-11-29T04:00:00Z',
 expires_at:'2026-11-29T06:00:00Z',action:'REQUEST_MANUAL_SYNC_REVIEW_ONLY'};
const signature=(payload,key,domain)=>crypto.sign(null,
 Buffer.concat([Buffer.from(domain),canonical(payload)]),key.privateKey).toString('base64url');
const proposal=canonical({payload:proposalPayload,signature:signature(proposalPayload,keys[2],PROPOSAL_DOMAIN)});
const ctx={sourceBytes,destinationBytes,sourceId:'source-archive',destinationId:'destination-archive',
 sourceFloor:{sequence:0,head:null},destinationFloor:{sequence:0,head:null},
 proposerTrust:proposer,now:Date.parse('2026-11-29T05:00:00Z'),usedProposalIds:[]};
function receipt(i,patch={}){
 const payload={schema:'palaco.citadel.atelier.sync-receipt/1',recipient_id:trust[i].recipientId,
 receipt_id:(i?'f':'e').repeat(64),proposal_sha256:sha(proposal),
 proposal_id:proposalPayload.proposal_id,source_archive:'source-archive',
 destination_archive:'destination-archive',proposed_head_sha256:b.entry_sha256,
 received_at:'2026-11-29T04:30:00Z',
 action:'ACKNOWLEDGE_MANUAL_PROPOSAL_REVIEW_ONLY',...patch};
 return canonical({payload,signature:signature(payload,keys[i],DOMAIN)});
}
const check=(r=[receipt(0),receipt(1)],t=[trust[0],trust[1]],c=ctx,used=[])=>
 verifyReceipts(proposal,r,t,c,used);

function scenario(fn){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-audit-'));
 try{fn(root);}finally{fs.rmSync(root,{recursive:true,force:true});}
}
const inventory=(ids)=>({schema:'palaco.citadel.atelier.external-receipt-inventory/1',
 entries:ids,decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false});
const contexts=()=>({[proposalPayload.proposal_id]:{trusts:[trust[0],trust[1]],ctx}});
function setup(root){
 const stored=archive(root,proposal,[receipt(0),receipt(1)],[trust[0],trust[1]],ctx);
 return {stored,expected:inventory([{proposal_id:proposalPayload.proposal_id,
 manifest_sha256:stored.manifest_sha256}])};
}

const signer=crypto.generateKeyPairSync('ed25519');
const anchor={signerId:'inventory-custodian',status:'ACTIVE',
 publicKeyPem:signer.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(signer.publicKey.export({type:'spki',format:'der'}))};
function checkpoint(sequence,previous,inv,patch={}){
 const payload={schema:'palaco.citadel.atelier.signed-receipt-inventory-checkpoint/1',
  repository:'Maurits-pixe/PALACO-Citadel',sequence,previous_sha256:previous,
  signer_id:anchor.signerId,inventory_sha256:sha(canonical(inv)),inventory:inv,
  decision:'HOLD',publication:'DENY',release_approved:false,
  remote_custody_proven:false,...patch};
 return canonical({payload,signature:crypto.sign(null,
  Buffer.concat([Buffer.from(INVENTORY_DOMAIN),canonical(payload)]),
  signer.privateKey).toString('base64url')});
}

const witnessKeys=[crypto.generateKeyPairSync('ed25519'),crypto.generateKeyPairSync('ed25519')];
const witnessTrust=witnessKeys.map((k,i)=>({witnessId:'inventory-witness-'+i,
 status:'ACTIVE',publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(k.publicKey.export({type:'spki',format:'der'}))}));
const now=Date.parse('2026-11-29T05:00:00Z');
function signWitness(index,checkpointBytes,inventory,patch={}){
 const p={schema:'palaco.citadel.atelier.inventory-head-witness/1',
 witness_id:witnessTrust[index].witnessId,observation_id:(index?'e':'d').repeat(64),
 checkpoint_sequence:1,checkpoint_sha256:sha(checkpointBytes),
 inventory_sha256:sha(canonical(inventory)),
 observed_at:'2026-11-29T04:30:00Z',
 action:'ACKNOWLEDGE_PINNED_INVENTORY_HEAD_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 external_custody_proven:false,...patch};
 return canonical({payload:p,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(WITNESS_DOMAIN),canonical(p)]),
 witnessKeys[index].privateKey).toString('base64url')});
}
function testContext(){
 const inv=inventory([{proposal_id:'b'.repeat(64),manifest_sha256:'c'.repeat(64)}]);
 const cp=checkpoint(1,null,inv);
 const witnesses=[signWitness(0,cp,inv),signWitness(1,cp,inv)];
 return {inv,cp,witnesses,floor:{sequence:1,head:sha(cp)}};
}
function validate(x,receipts=x.witnesses,trusts=witnessTrust,external=x.floor,used=[]){
 return verifyWitnesses([x.cp],anchor,external,receipts,trusts,now,used);
}
test('dual independently pinned signatures agree on precise checkpoint and HOLD',()=>{
 const x=testContext(),v=validate(x);
 assert.equal(v.result,'TWO_PINNED_INVENTORY_HEAD_WITNESSES_AGREE');
 assert.equal(v.observations.length,2);assert.equal(v.release_approved,false);
 assert.equal(v.external_custody_proven,false);
 assert.equal(v.externally_independent_witnesses_proven,false);
});
test('witness reporting a different signed head or inventing GO fails closed',()=>{
 const x=testContext();
 assert.throws(()=>validate(x,[x.witnesses[0],
  signWitness(1,x.cp,x.inv,{checkpoint_sha256:'f'.repeat(64)})]),/Split-view/);
 assert.throws(()=>validate(x,[signWitness(0,x.cp,x.inv,{release_approved:true}),x.witnesses[1]]),/authority/);
});
test('revoked identity, duplicate signer and incorrect public key refused',()=>{
 const x=testContext();
 assert.throws(()=>validate(x,x.witnesses,[{...witnessTrust[0],status:'REVOKED'},witnessTrust[1]]),/Revoked/);
 assert.throws(()=>validate(x,[x.witnesses[0],x.witnesses[0]],[witnessTrust[0],witnessTrust[0]]),/duplicated/);
 assert.throws(()=>validate(x,x.witnesses,[{...witnessTrust[0],spkiSha256:'f'.repeat(64)},witnessTrust[1]]),/Untrusted/);
});
test('reused external observation ID and duplicate receipt are rejected',()=>{
 const x=testContext();
 assert.throws(()=>validate(x,x.witnesses,witnessTrust,x.floor,['d'.repeat(64)]),/replay/);
 assert.throws(()=>validate(x,[x.witnesses[0],
  signWitness(1,x.cp,x.inv,{observation_id:'d'.repeat(64)})]),/replay/);
});
test('missing independent checkpoint floor and stale timestamp fail closed',()=>{
 const x=testContext();
 assert.throws(()=>validate(x,x.witnesses,witnessTrust,{sequence:1,head:'f'.repeat(64)}),/independent pin/);
 assert.throws(()=>validate(x,[signWitness(0,x.cp,x.inv,{observed_at:'2026-11-27T04:00:00Z'}),x.witnesses[1]]),/stale/);
 assert.throws(()=>validate(x,[signWitness(0,x.cp,x.inv,{observed_at:'2026-11-29T06:00:00Z'}),x.witnesses[1]]),/future/);
});
test('tampered or noncanonical signed witness rejected',()=>{
 const x=testContext(),changed=JSON.parse(x.witnesses[0]);
 changed.payload.observed_at='2026-11-29T04:31:00Z';
 assert.throws(()=>validate(x,[canonical(changed),x.witnesses[1]]),/signature/);
 assert.throws(()=>validate(x,[Buffer.concat([x.witnesses[0],Buffer.from(' ')]),x.witnesses[1]]),/Noncanonical/);
});
