'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {entryHash,LIMIT}=require('./github-spent-recovery-register.cjs');
const {verifyProposal,DOMAIN}=require('./github-signed-sync-proposal.cjs');
const pair=crypto.generateKeyPairSync('ed25519');
const trusted={proposerId:'reviewer-sync-1',
 publicKeyPem:pair.publicKey.export({format:'pem',type:'spki'}),
 spkiSha256:sha(pair.publicKey.export({format:'der',type:'spki'}))};
function record(n,prev,letter){
 const e={schema:'palaco.citadel.atelier.spent-recovery-review/1',
  sequence:n,decision_id:letter.repeat(64),assessment_sha256:'a'.repeat(64),
  reviewer_ids:['reviewer-1','reviewer-2'],previous_sha256:prev,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,limitation:LIMIT};
 e.entry_sha256=entryHash(e);return e;
}
const r1=record(1,null,'b'),r2=record(2,r1.entry_sha256,'c');
const snapshot=(id,records)=>canonical({schema:'palaco.citadel.atelier.spent-registry-snapshot/1',
 repository:'Maurits-pixe/PALACO-Citadel',archive_id:id,records,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false});
const source=snapshot('archive-source',[r1,r2]);
const destination=snapshot('archive-destination',[r1]);
const floor={sequence:0,head:null};
const now=Date.parse('2026-11-29T05:00:00Z');
const pid='d'.repeat(64);
function proposal(patch={},src=source,dst=destination){
 const p={schema:'palaco.citadel.atelier.signed-sync-proposal/1',
 proposer_id:trusted.proposerId,source_archive:'archive-source',
 destination_archive:'archive-destination',
 source_snapshot_sha256:sha(src),destination_snapshot_sha256:sha(dst),
 source_sequence:2,source_head_sha256:r2.entry_sha256,
 destination_sequence:1,destination_head_sha256:r1.entry_sha256,
 proposed_head_sha256:r2.entry_sha256,missing_record_hashes:[r2.entry_sha256],
 proposal_id:pid,created_at:'2026-11-29T04:00:00Z',
 expires_at:'2026-11-29T06:00:00Z',
 action:'REQUEST_MANUAL_SYNC_REVIEW_ONLY',...patch};
 const signature=crypto.sign(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),pair.privateKey).toString('base64url');
 return canonical({payload:p,signature});
}
const check=(p=proposal(),s=source,d=destination,t=trusted,n=now,spent=[])=>
 verifyProposal(p,s,d,'archive-source','archive-destination',floor,floor,t,n,spent);
test('exact signed prefix-extension proposal stays manual HOLD without transfer',()=>{
 const r=check();assert.equal(r.result,'PINNED_SIGNATURE_VALID_MANUAL_SYNC_REVIEW_ONLY');
 assert.equal(r.missing_count,1);assert.equal(r.transfer_performed,false);
 assert.equal(r.synchronization_authorized,false);assert.equal(r.release_approved,false);
});
test('replayed proposal ID and expired or future decision are refused',()=>{
 assert.throws(()=>check(undefined,source,destination,trusted,now,[pid]),/consumed/);
 assert.throws(()=>check(undefined,source,destination,trusted,Date.parse('2026-11-29T06:00:00Z')),/validity/);
 assert.throws(()=>check(undefined,source,destination,trusted,Date.parse('2026-11-29T03:00:00Z')),/validity/);
});
test('forked or stale destination is never approved for synchronization',()=>{
 const fork=record(2,r1.entry_sha256,'e');
 const b=snapshot('archive-destination',[r1,fork]);
 assert.throws(()=>check(proposal({},source,b),source,b),/Fork|stale|history/);
 const full=snapshot('archive-destination',[r1,r2]);
 assert.throws(()=>check(proposal({},source,full),source,full),/Fork|stale|history/);
});
test('modified proposal payload or untrusted pinned key is refused',()=>{
 const payload=JSON.parse(proposal());payload.payload.proposal_id='e'.repeat(64);
 assert.throws(()=>check(canonical(payload)),/signature/);
 const wrong={...trusted,spkiSha256:'f'.repeat(64)};
 assert.throws(()=>check(undefined,source,destination,wrong),/Untrusted/);
});
test('tampered snapshots, missing segment and wrong archive IDs are refused',()=>{
 const changed=Buffer.concat([source,Buffer.from(' ')]);
 assert.throws(()=>check(undefined,changed),/byte binding/);
 assert.throws(()=>check(proposal({missing_record_hashes:['f'.repeat(64)]})),/missing record/);
 assert.throws(()=>verifyProposal(proposal(),source,destination,'archive-destination','archive-source',floor,floor,trusted,now),/identity/);
});
test('forged GO, excessive validity and noncanonical envelope fail closed',()=>{
 assert.throws(()=>check(proposal({release_approved:true})),/proposal|fields/);
 assert.throws(()=>check(proposal({expires_at:'2026-12-10T06:00:00Z'})),/validity/);
 assert.throws(()=>check(Buffer.concat([proposal(),Buffer.from(' ')])),/Noncanonical/);
});
