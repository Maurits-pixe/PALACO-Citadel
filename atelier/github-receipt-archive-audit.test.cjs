'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {entryHash,LIMIT}=require('./github-spent-recovery-register.cjs');
const {DOMAIN:PROPOSAL_DOMAIN}=require('./github-signed-sync-proposal.cjs');
const {DOMAIN,verifyReceipts}=require('./github-dual-sync-receipt.cjs');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {archive}=require('./github-receipt-evidence-archive.cjs');
const {audit}=require('./github-receipt-archive-audit.cjs');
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
test('externally pinned inventory audit verifies complete local evidence while denying custody',()=>scenario(root=>{
 const {expected}=setup(root),r=audit(root,expected,contexts());
 assert.equal(r.archive_count,1);assert.equal(r.unique_receipt_count,2);
 assert.equal(r.archival_completeness_relative_to_pin,true);
 assert.equal(r.external_custody_proven,false);assert.equal(r.release_approved,false);
}));
test('missing, renamed or unexpected archive rejected relative to pin',()=>scenario(root=>{
 const {stored,expected}=setup(root);
 fs.renameSync(stored.directory,stored.directory+'-hidden');
 assert.throws(()=>audit(root,expected,contexts()),/Unknown|missing|uncommitted/);
 fs.renameSync(stored.directory+'-hidden',stored.directory);
 fs.mkdirSync(path.join(root,'receipt-'+'a'.repeat(64)));
 assert.throws(()=>audit(root,expected,contexts()),/unexpected|rolled back/);
}));
test('changed original evidence or manifest digest is rejected',()=>scenario(root=>{
 const {stored,expected}=setup(root);
 const receiptPath=path.join(stored.directory,'receipt-a.json');
 fs.appendFileSync(receiptPath,' ');
 assert.throws(()=>audit(root,expected,contexts()),/Noncanonical/);
 fs.writeFileSync(receiptPath,receipt(0));
 const bad=inventory([{proposal_id:proposalPayload.proposal_id,manifest_sha256:'f'.repeat(64)}]);
 assert.throws(()=>audit(root,bad,contexts()),/independently pinned manifest/);
}));
test('active writer and incomplete staged archive fail closed',()=>scenario(root=>{
 const {expected}=setup(root);
 fs.mkdirSync(path.join(root,'.receipt-archive-lock'));
 assert.throws(()=>audit(root,expected,contexts()),/transaction/);
 fs.rmdirSync(path.join(root,'.receipt-archive-lock'));
 fs.mkdirSync(path.join(root,'.prepare-receipt-'+'a'.repeat(64)));
 assert.throws(()=>audit(root,expected,contexts()),/transaction/);
}));
test('revoked recipient or changed trust pin never claims independent custody',()=>scenario(root=>{
 const {expected}=setup(root),bad=contexts();
 bad[proposalPayload.proposal_id].trusts=[{...trust[0],status:'REVOKED'},trust[1]];
 assert.throws(()=>audit(root,expected,bad),/Revoked/);
 const badPin=contexts();
 badPin[proposalPayload.proposal_id].trusts=[{...trust[0],spkiSha256:'f'.repeat(64)},trust[1]];
 assert.throws(()=>audit(root,expected,badPin),/Untrusted/);
}));
test('duplicate inventory pin, forged custody and absent trust rejected',()=>scenario(root=>{
 const {expected}=setup(root);
 const dup=inventory([...expected.entries,...expected.entries]);
 assert.throws(()=>audit(root,dup,contexts()),/duplicate/);
 assert.throws(()=>audit(root,{...expected,remote_custody_proven:true},contexts()),/independently pinned/);
 assert.throws(()=>audit(root,expected,{}),/trust configuration/);
}));
