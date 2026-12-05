'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {entryHash,LIMIT}=require('./github-spent-recovery-register.cjs');
const {DOMAIN:PROPOSAL_DOMAIN}=require('./github-signed-sync-proposal.cjs');
const {DOMAIN,verifyReceipts}=require('./github-dual-sync-receipt.cjs');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {archive,inspect}=require('./github-receipt-evidence-archive.cjs');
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
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-receipts-'));
 try{fn(root);}finally{fs.rmSync(root,{recursive:true,force:true});}
}
test('archive contains exact original proposal and both signed receipts with HOLD',()=>scenario(root=>{
 const receipts=[receipt(0),receipt(1)];
 const result=archive(root,proposal,receipts,[trust[0],trust[1]],ctx);
 const verified=inspect(result.directory,[trust[0],trust[1]],ctx);
 assert.equal(verified.manifest.receipts.length,2);
 assert.equal(verified.manifest.remote_custody_proven,false);
 assert.equal(verified.manifest.release_approved,false);
 assert.equal(verified.proposal.equals(proposal),true);
 assert.deepEqual(fs.readdirSync(result.directory).sort(),
 ['manifest.json','proposal.json','receipt-a.json','receipt-b.json']);
}));
test('repeated proposal archive and consumed receipt IDs are refused',()=>scenario(root=>{
 const receipts=[receipt(0),receipt(1)];
 archive(root,proposal,receipts,[trust[0],trust[1]],ctx);
 assert.throws(()=>archive(root,proposal,receipts,[trust[0],trust[1]],ctx),/replay|Repeated/);
 assert.throws(()=>archive(root,proposal,receipts,[trust[0],trust[1]],ctx),/replay|Repeated/);
}));
test('changed original proposal and changed receipt bytes break post-commit verification',()=>scenario(root=>{
 const result=archive(root,proposal,[receipt(0),receipt(1)],[trust[0],trust[1]],ctx);
 fs.appendFileSync(path.join(result.directory,'proposal.json'),' ');
 assert.throws(()=>inspect(result.directory,[trust[0],trust[1]],ctx),/Noncanonical|proposal|Malformed/);
 fs.writeFileSync(path.join(result.directory,'proposal.json'),proposal);
 const p=path.join(result.directory,'receipt-a.json');
 fs.appendFileSync(p,' ');
 assert.throws(()=>inspect(result.directory,[trust[0],trust[1]],ctx),/Noncanonical/);
}));
test('changed manifest, additional files or symlinks are refused',()=>scenario(root=>{
 const result=archive(root,proposal,[receipt(0),receipt(1)],[trust[0],trust[1]],ctx);
 const manifestPath=path.join(result.directory,'manifest.json');
 const m=JSON.parse(fs.readFileSync(manifestPath,'utf8'));m.remote_custody_proven=true;
 fs.writeFileSync(manifestPath,canonical(m));
 assert.throws(()=>inspect(result.directory,[trust[0],trust[1]],ctx),/manifest/);
 fs.writeFileSync(manifestPath,canonical(result.manifest));
 const extra=path.join(result.directory,'extra.json');
 fs.writeFileSync(extra,'{}');
 assert.throws(()=>inspect(result.directory,[trust[0],trust[1]],ctx),/extraneous/);
 fs.rmSync(extra);
 fs.renameSync(manifestPath,path.join(root,'saved-manifest'));
 fs.symlinkSync(path.join(root,'saved-manifest'),manifestPath);
 assert.throws(()=>inspect(result.directory,[trust[0],trust[1]],ctx),/ELOOP|symbolic link|symlink/);
}));
test('interrupted staging remains quarantined, no committed record or unsafe retry',()=>scenario(root=>{
 assert.throws(()=>archive(root,proposal,[receipt(0),receipt(1)],[trust[0],trust[1]],ctx,
 {failAfterProposal:true}),/Injected/);
 assert.equal(fs.readdirSync(root).filter(x=>x.startsWith('receipt-')).length,0);
 assert.throws(()=>archive(root,proposal,[receipt(0),receipt(1)],[trust[0],trust[1]],ctx),/quarantined/);
}));
test('conflicting writer lock, revoked recipient or forged custody claim fail closed',()=>scenario(root=>{
 const lock=path.join(root,'.receipt-archive-lock');fs.mkdirSync(lock);
 assert.throws(()=>archive(root,proposal,[receipt(0),receipt(1)],[trust[0],trust[1]],ctx),/EEXIST/);
 assert.equal(fs.existsSync(lock),true);fs.rmdirSync(lock);
 assert.throws(()=>archive(root,proposal,[receipt(0),receipt(1)],
 [{...trust[0],status:'REVOKED'},trust[1]],ctx),/Revoked/);
 const altered=JSON.parse(receipt(0));altered.payload.remote_custody_proven=true;
 assert.throws(()=>archive(root,proposal,[canonical(altered),receipt(1)],
 [trust[0],trust[1]],ctx),/Noncanonical/);
}));
