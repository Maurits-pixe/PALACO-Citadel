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
test('pinned signed checkpoint audits archived receipt bytes without custody promotion',()=>scenario(root=>{
 const {expected}=setup(root),one=checkpoint(1,null,expected);
 const r=auditSignedInventory(root,[one],anchor,{sequence:1,head:sha(one)},contexts());
 assert.equal(r.archive_count,1);assert.equal(r.checkpoint_sequence,1);
 assert.equal(r.external_custody_proven,false);assert.equal(r.release_approved,false);
}));
test('valid monotone checkpoint successor retained with unchanged prior entries',()=>scenario(root=>{
 const {expected}=setup(root),one=checkpoint(1,null,expected);
 const two=checkpoint(2,sha(one),expected);
 const v=verifyChain([one,two],anchor,{sequence:1,head:sha(one)});
 assert.equal(v.sequence,2);assert.equal(v.head,sha(two));
 assert.equal(auditSignedInventory(root,[one,two],anchor,{sequence:2,head:sha(two)},contexts()).decision,'HOLD');
}));
test('rollback below pinned height and changed independent head are refused',()=>scenario(root=>{
 const {expected}=setup(root),one=checkpoint(1,null,expected);
 assert.throws(()=>verifyChain([one],anchor,{sequence:2,head:'f'.repeat(64)}),/rolled back/);
 assert.throws(()=>verifyChain([one],anchor,{sequence:1,head:'f'.repeat(64)}),/independent pin/);
 assert.throws(()=>verifyChain([one],anchor,{sequence:0,head:null}),/nonzero/);
}));
test('missing predecessor or forged checkpoint sequence is rejected',()=>scenario(root=>{
 const {expected}=setup(root),one=checkpoint(1,null,expected);
 const broken=checkpoint(2,'f'.repeat(64),expected);
 assert.throws(()=>verifyChain([one,broken],anchor,{sequence:1,head:sha(one)}),/discontinuity/);
 const skip=checkpoint(3,sha(one),expected);
 assert.throws(()=>verifyChain([one,skip],anchor,{sequence:1,head:sha(one)}),/sequence/);
}));
test('signed inventory cannot remove, reorder or alter old archive bindings',()=>scenario(root=>{
 const {expected}=setup(root),one=checkpoint(1,null,expected);
 const changed=inventory([{...expected.entries[0],manifest_sha256:'f'.repeat(64)}]);
 const two=checkpoint(2,sha(one),changed);
 assert.throws(()=>verifyChain([one,two],anchor,{sequence:1,head:sha(one)}),/changed/);
 const blank=inventory([]);
 const three=checkpoint(2,sha(one),blank);
 assert.throws(()=>verifyChain([one,three],anchor,{sequence:1,head:sha(one)}),/truncated|checkpoint/);
}));
test('invalid signature, revoked pin and forged release authority rejected',()=>scenario(root=>{
 const {expected}=setup(root),one=checkpoint(1,null,expected);
 const forged=JSON.parse(one);forged.payload.inventory_sha256='f'.repeat(64);
 assert.throws(()=>verifyChain([canonical(forged)],anchor,{sequence:1,head:sha(one)}),/checkpoint/);
 assert.throws(()=>verifyChain([one],{...anchor,status:'REVOKED'},{sequence:1,head:sha(one)}),/active signer/);
 assert.throws(()=>verifyChain([checkpoint(1,null,expected,{release_approved:true})],anchor,
  {sequence:1,head:sha(one)}),/forged authority/);
}));
