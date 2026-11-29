'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {entryHash,LIMIT}=require('./github-spent-recovery-register.cjs');
const {DOMAIN:PROPOSAL_DOMAIN}=require('./github-signed-sync-proposal.cjs');
const {DOMAIN,verifyReceipts}=require('./github-dual-sync-receipt.cjs');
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
test('two valid bound receipts retain HOLD and prove no remote custody',()=>{
 const x=check();assert.equal(x.result,'TWO_PINNED_RECEIPTS_VALID_MANUAL_REVIEW_ONLY');
 assert.equal(x.receipts.length,2);assert.equal(x.remote_custody_proven,false);
 assert.equal(x.synchronization_authorized,false);assert.equal(x.release_approved,false);
});
test('revoked key and wrong pinned public key rejected',()=>{
 assert.throws(()=>check(undefined,[{...trust[0],status:'REVOKED'},trust[1]]),/Revoked/);
 assert.throws(()=>check(undefined,[{...trust[0],spkiSha256:'f'.repeat(64)},trust[1]]),/Untrusted/);
});
test('duplicate recipient, receipt ID and externally consumed receipt rejected',()=>{
 assert.throws(()=>check([receipt(0),receipt(0)],[trust[0],trust[0]]),/duplicate|Revoked/);
 assert.throws(()=>check([receipt(0),receipt(1,{receipt_id:'e'.repeat(64)})]),/replay/);
 assert.throws(()=>check(undefined,undefined,ctx,['e'.repeat(64)]),/replay/);
});
test('wrong proposal hash, destination, head and tampered signature rejected',()=>{
 assert.throws(()=>check([receipt(0,{proposal_sha256:'f'.repeat(64)}),receipt(1)]),/binding/);
 assert.throws(()=>check([receipt(0,{destination_archive:'other-archive'}),receipt(1)]),/binding/);
 assert.throws(()=>check([receipt(0,{proposed_head_sha256:'f'.repeat(64)}),receipt(1)]),/binding/);
 const changed=JSON.parse(receipt(0));changed.payload.received_at='2026-11-29T04:40:00Z';
 assert.throws(()=>check([canonical(changed),receipt(1)]),/signature/);
});
test('expired, future and malformed receipt clock fail closed',()=>{
 assert.throws(()=>check([receipt(0,{received_at:'2026-11-29T06:00:00Z'}),receipt(1)]),/validity/);
 assert.throws(()=>check([receipt(0,{received_at:'2026-11-29T05:30:00Z'}),receipt(1)]),/validity/);
 assert.throws(()=>check([receipt(0,{received_at:'2026-02-30T00:00:00Z'}),receipt(1)]),/UTC/);
});
test('forged GO, broken proposal trust and noncanonical envelope fail closed',()=>{
 assert.throws(()=>check([receipt(0,{release_approved:true}),receipt(1)]),/Noncanonical/);
 assert.throws(()=>check(undefined,undefined,{...ctx,proposerTrust:{...proposer,spkiSha256:'f'.repeat(64)}}),/Untrusted/);
 assert.throws(()=>check([Buffer.concat([receipt(0),Buffer.from(' ')]),receipt(1)]),/Noncanonical/);
});
