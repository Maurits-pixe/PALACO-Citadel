'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {DOMAIN:INVENTORY_DOMAIN}=require('./github-signed-receipt-inventory.cjs');
const {DOMAIN:WITNESS_DOMAIN}=require('./github-dual-inventory-witness.cjs');
const {DOMAIN:ROSTER_DOMAIN,verifyRosterChain,verifyUsingRoster}=require('./github-witness-trust-roster.cjs');
const pairs=Array.from({length:4},()=>crypto.generateKeyPairSync('ed25519'));
function trust(k,id){return {signerId:id,publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),
 spkiSha256:sha(k.publicKey.export({type:'spki',format:'der'})),status:'ACTIVE'};}
const root=trust(pairs[0],'root-signer');
const checkpointRoot=trust(pairs[1],'inventory-signer');
const witnesses=[2,3].map((i)=>({witness_id:'witness-'+i,
 public_key_pem:pairs[i].publicKey.export({type:'spki',format:'pem'}),
 spki_sha256:sha(pairs[i].publicKey.export({type:'spki',format:'der'})),
 operator_domain:'witness-domain-'+i,status:'ACTIVE'}));
function sign(payload,key,domain){return canonical({payload,signature:crypto.sign(null,
 Buffer.concat([Buffer.from(domain),canonical(payload)]),
 key.privateKey).toString('base64url')});}
const inv={schema:'palaco.citadel.atelier.external-receipt-inventory/1',
 entries:[{proposal_id:'a'.repeat(64),manifest_sha256:'b'.repeat(64)}],
 decision:'HOLD',publication:'DENY',release_approved:false,remote_custody_proven:false};
const checkpoint=sign({schema:'palaco.citadel.atelier.signed-receipt-inventory-checkpoint/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence:1,previous_sha256:null,
 signer_id:checkpointRoot.signerId,inventory_sha256:sha(canonical(inv)),
 inventory:inv,decision:'HOLD',publication:'DENY',release_approved:false,
 remote_custody_proven:false},pairs[1],INVENTORY_DOMAIN);
const cpFloor={sequence:1,head:sha(checkpoint)};
function roster(sequence,prior,entries=witnesses,overrides={}){
 const payload={schema:'palaco.citadel.atelier.witness-trust-roster/1',
 repository:'Maurits-pixe/PALACO-Citadel',sequence,previous_sha256:prior,
 root_signer_id:root.signerId,archive_operator_domain:'archive-owner',
 entries,decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
 ...overrides};
 return sign(payload,pairs[0],ROSTER_DOMAIN);
}
function observation(i,patch={}){
 const w=witnesses[i];
 return sign({schema:'palaco.citadel.atelier.inventory-head-witness/1',
 witness_id:w.witness_id,observation_id:(i?'e':'d').repeat(64),
 checkpoint_sequence:1,checkpoint_sha256:sha(checkpoint),
 inventory_sha256:sha(canonical(inv)),observed_at:'2026-11-29T05:00:00Z',
 action:'ACKNOWLEDGE_PINNED_INVENTORY_HEAD_ONLY',
 decision:'HOLD',publication:'DENY',release_approved:false,
 external_custody_proven:false,...patch},pairs[i+2],WITNESS_DOMAIN);
}
const at=Date.parse('2026-11-29T06:00:00Z');
const pair=[observation(0),observation(1)];
const r1=roster(1,null);
function evaluate(chain=[r1],obs=pair,trustRoot=root,floor={sequence:1,head:sha(r1)}){
 return verifyUsingRoster([checkpoint],checkpointRoot,cpFloor,obs,
 chain,trustRoot,floor,at,[]);
}
test('two active witnesses from distinct declared domains, HOLD only',()=>{
 const result=evaluate();
 assert.equal(result.result,'TWO_PINNED_INVENTORY_HEAD_WITNESSES_AGREE');
 assert.equal(result.operator_separation_checked,true);
 assert.equal(result.externally_independent_witnesses_proven,false);
 assert.equal(result.release_approved,false);
});
test('revocation is permanent, no stale floor or historical resurrection',()=>{
 const revoked=[witnesses[0],{...witnesses[1],status:'REVOKED'}];
 const r2=roster(2,sha(r1),revoked);
 const r3=roster(3,sha(r2),witnesses);
 assert.throws(()=>evaluate([r1,r2],pair,root,{sequence:2,head:sha(r2)}),/Revoked/);
 assert.throws(()=>evaluate([r1,r2,r3],pair),/revocation/);
 assert.throws(()=>evaluate([r1],pair,root,{sequence:2,head:sha(r2)}),/below external/);
});
test('forged trust root and changed roster signature rejected',()=>{
 const forged={...root,spkiSha256:'f'.repeat(64)};
 assert.throws(()=>evaluate([r1],pair,forged),/Untrusted roster root/);
 const obj=JSON.parse(r1);obj.payload.entries[0].status='REVOKED';
 assert.throws(()=>evaluate([canonical(obj)]),/signature/);
});
test('same operator or archive operator role fails closed',()=>{
 const same=[witnesses[0],{...witnesses[1],operator_domain:witnesses[0].operator_domain}];
 const x=roster(1,null,same);
 assert.throws(()=>evaluate([x],pair,root,{sequence:1,head:sha(x)}),/same operator/);
 const wrong=[{...witnesses[0],operator_domain:'archive-owner'},witnesses[1]];
 const y=roster(1,null,wrong);
 assert.throws(()=>evaluate([y],pair,root,{sequence:1,head:sha(y)}),/roles/);
});
test('append-only history cannot rewrite identity, key, domain or sequence',()=>{
 const mutated=[{...witnesses[0],operator_domain:'other-operator'},witnesses[1]];
 const newer=roster(2,sha(r1),mutated);
 assert.throws(()=>verifyRosterChain([r1,newer],root,{sequence:1,head:sha(r1)}),/identity history/);
 const skip=roster(3,sha(r1));
 assert.throws(()=>verifyRosterChain([r1,skip],root,{sequence:1,head:sha(r1)}),/sequence/);
});
test('observation replay, stale inventory floor and forged GO refused',()=>{
 assert.throws(()=>verifyUsingRoster([checkpoint],checkpointRoot,cpFloor,pair,
 [r1],root,{sequence:1,head:sha(r1)},at,['d'.repeat(64)]),/replay/);
 assert.throws(()=>verifyUsingRoster([checkpoint],checkpointRoot,
 {sequence:1,head:'f'.repeat(64)},pair,[r1],root,{sequence:1,head:sha(r1)},at,[]),/independent pin/);
 const bad=observation(0,{release_approved:true});
 assert.throws(()=>evaluate([r1],[bad,observation(1)]),/authority/);
});
