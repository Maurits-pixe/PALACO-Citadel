'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical,fingerprint,rosterDigest,verifyQuorum}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {DOMAIN,verifyHistory,transitionPayload}=require('./github-proof-v7106-reviewer-history-continuity.cjs');
function fixture(){
 const pairs=new Map(['reviewer-a','reviewer-b','reviewer-c','reviewer-d']
  .map(id=>[id,crypto.generateKeyPairSync('ed25519')]));
 const record=id=>({id,public_key_pem:pairs.get(id).publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(pairs.get(id).publicKey),revoked:false});
 const genesis={revision:1,reviewers:['reviewer-a','reviewer-b','reviewer-c'].map(record)};
 const rev2={revision:2,reviewers:genesis.reviewers.map(r=>({...r,revoked:r.id==='reviewer-b'}))};
 const rev3={revision:3,reviewers:[...rev2.reviewers.map(r=>({...r})),record('reviewer-d')]};
 function sign(old,next,ids){
  const payload=transitionPayload({
   previous_sha256:rosterDigest(old),revision:next.revision,roster:next
  });
  const signed=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]);
  return {previous_sha256:rosterDigest(old),revision:next.revision,roster:next,
   signatures:ids.map(id=>({reviewer_id:id,
    spki_sha256:fingerprint(pairs.get(id).publicKey),
    signature:crypto.sign(null,signed,pairs.get(id).privateKey).toString('base64url')}))};
 }
 const transitions=[sign(genesis,rev2,['reviewer-a','reviewer-b']),
                    sign(rev2,rev3,['reviewer-a','reviewer-c'])];
 const pins={genesis_sha256:rosterDigest(genesis),head_sha256:rosterDigest(rev3),
  floor_revision:2,floor_sha256:rosterDigest(rev2)};
 return {genesis,transitions,pins,pairs,rev2,rev3,sign};
}
test('v7.106 verifies 2 successive independently signed reviewer history transitions under HOLD',()=>{
 const r=verifyHistory(fixture());
 assert.equal(r.current_revision,3);assert.equal(r.verified_transitions,2);
 assert.equal(r.roster.reviewers.find(x=>x.id==='reviewer-b').revoked,true);
 assert.equal(r.release_approved,false);assert.equal(r.authorization,'DENY');
});
test('v7.106 refuses historic head rollback even when old checkpoint is signed',()=>{
 const f=fixture();f.transitions.pop();f.pins.head_sha256=rosterDigest(f.rev2);
 assert.throws(()=>verifyHistory(f),/below external rollback floor|Latest roster differs|historical rollback floor digest not present/);
});
test('v7.106 refuses missing independent genesis and latest head anchors',()=>{
 const f=fixture();f.pins.genesis_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistory(f),/Genesis reviewer history differs/);
 const g=fixture();g.pins.head_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistory(g),/Latest roster differs/);
});
test('v7.106 rejects a skipped or repeated historical revision',()=>{
 const f=fixture();f.transitions[1].revision=4;
 assert.throws(()=>verifyHistory(f),/revision gap or rollback/);
 const g=fixture();g.transitions[1].revision=2;
 assert.throws(()=>verifyHistory(g),/revision gap or rollback/);
});
test('v7.106 refuses overwritten predecessor hash and wrong revocation floor hash',()=>{
 const f=fixture();f.transitions[1].previous_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistory(f),/predecessor hash mismatch/);
 const g=fixture();g.pins.floor_sha256='0'.repeat(64);
 assert.throws(()=>verifyHistory(g),/rollback floor digest not present/);
});
test('v7.106 refuses reopening revoked reviewer identity',()=>{
 const f=fixture();f.transitions[1].roster.reviewers.find(x=>x.id==='reviewer-b').revoked=false;
 assert.throws(()=>verifyHistory(f),/Revoked reviewer cannot be reinstated/);
});
test('v7.106 refuses silent reviewer deletion and key substitution',()=>{
 const f=fixture();f.transitions[1].roster.reviewers=f.transitions[1].roster.reviewers.filter(x=>x.id!=='reviewer-b');
 assert.throws(()=>verifyHistory(f),/Historical reviewer identity cannot disappear/);
 const g=fixture(),rec=g.transitions[1].roster.reviewers.find(x=>x.id==='reviewer-c');
 rec.public_key_pem=g.pairs.get('reviewer-d').publicKey.export({format:'pem',type:'spki'}).toString();
 rec.spki_sha256=fingerprint(g.pairs.get('reviewer-d').publicKey);
 assert.throws(()=>verifyHistory(g),/Reviewer identity public key substitution/);
});
test('v7.106 refuses revoked predecessor signer even when signature predates revocation',()=>{
 const f=fixture();f.transitions[1]=f.sign(f.rev2,f.rev3,['reviewer-a','reviewer-b']);
 assert.throws(()=>verifyHistory(f),/Revoked historical signer/);
});
test('v7.106 rejects replaying one signer twice and forged witness signature',()=>{
 const f=fixture();f.transitions[0].signatures[1]={...f.transitions[0].signatures[0]};
 assert.throws(()=>verifyHistory(f),/Duplicated historical signer/);
 const g=fixture();g.transitions[0].signatures[1].signature=g.transitions[0].signatures[0].signature;
 assert.throws(()=>verifyHistory(g),/Invalid historical reviewer transition signature/);
});
test('v7.106 requires exactly two independent predecessor signatures',()=>{
 const f=fixture();f.transitions[0].signatures.pop();
 assert.throws(()=>verifyHistory(f),/Exactly two independent predecessor signatures/);
});
test('v7.106 rejects missing external rollback floor and unobserved future floor',()=>{
 const f=fixture();f.pins.floor_sha256=undefined;
 assert.throws(()=>verifyHistory(f),/Missing independent pinned rollback floor digest/);
 const g=fixture();g.pins.floor_revision=4;
 assert.throws(()=>verifyHistory(g),/below external rollback floor/);
});
test('v7.106 rejects shuffled roster identity ordering and duplicate SPKI',()=>{
 const f=fixture();f.genesis.reviewers.reverse();
 assert.throws(()=>verifyHistory(f),/Roster identity ordering must be canonical/);
 const g=fixture();g.genesis.reviewers[1].spki_sha256=g.genesis.reviewers[0].spki_sha256;
 assert.throws(()=>verifyHistory(g),/SPKI pin mismatch/);
});
test('v7.106 refuses a missing or malformed historical transition',()=>{
 const f=fixture();f.transitions[0]=null;
 assert.throws(()=>verifyHistory(f),/Malformed historical transition/);
 const g=fixture();g.transitions=Array.from({length:129},()=>({}));
 assert.throws(()=>verifyHistory(g),/Unbounded historical reviewer transitions/);
});
test('v7.106 rejects unauthorized roster replacement even with two forged new signatures',()=>{
 const f=fixture();const newPairs=new Map(['reviewer-x','reviewer-y']
  .map(id=>[id,crypto.generateKeyPairSync('ed25519')]));
 const rogue={revision:2,reviewers:[...newPairs].map(([id,k])=>({id,
  public_key_pem:k.publicKey.export({format:'pem',type:'spki'}).toString(),
  spki_sha256:fingerprint(k.publicKey),revoked:false}))};
 const payload=transitionPayload({previous_sha256:rosterDigest(f.genesis),revision:2,roster:rogue});
 const bytes=Buffer.concat([DOMAIN,Buffer.from(canonical(payload))]);
 f.transitions=[{previous_sha256:rosterDigest(f.genesis),revision:2,roster:rogue,
  signatures:[...newPairs].map(([id,k])=>({reviewer_id:id,spki_sha256:fingerprint(k.publicKey),
   signature:crypto.sign(null,bytes,k.privateKey).toString('base64url')}))}];
 assert.throws(()=>verifyHistory(f),/Historical reviewer identity cannot disappear/);
});
