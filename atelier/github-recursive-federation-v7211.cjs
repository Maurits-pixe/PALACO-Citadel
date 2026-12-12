'use strict';
// A bounded, externally pinned tree of fully replayed v7.210 histories.
// No global completeness, remote consensus, or operational authority.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const D=require('./github-hierarchy-continuity-v7210.cjs'),H=require('./github-hierarchical-federation-v7209.cjs');
const R=require('./github-durable-differential-witness-v7204.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-RECURSIVE-FEDERATION-V7211\0',MAX_DEPTH=4,MAX_CHILDREN=8,MAX_NODES=128,MAX_LEAVES=64;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain recursive record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected recursive fields');}
function topology(catalog){
 exact(catalog,['root_id','nodes']);assert.ok(id(catalog.root_id)&&Array.isArray(catalog.nodes)&&catalog.nodes.length>=1&&catalog.nodes.length<=MAX_NODES,'Topology budget');
 const byId=new Map(),parents=new Map();let last='',leaves=0;
 for(const n of catalog.nodes){
  assert.ok(n&&['LEAF','GROUP'].includes(n.kind),'Invalid node kind');
  exact(n,n.kind==='LEAF'?['id','kind','hierarchy_id','base_receipt_sha256','pins']:['id','kind','children','roster_sha256','challenge']);
  assert.ok(id(n.id)&&n.id>last,'Node identity order or duplicate');last=n.id;byId.set(n.id,n);
  if(n.kind==='LEAF'){
   leaves++;assert.ok(id(n.hierarchy_id)&&hex(n.base_receipt_sha256),'Leaf identity or base pin');
   exact(n.pins,['genesis_sha256','head_sha256','floor_position','floor_sha256']);
   assert.ok(['genesis_sha256','head_sha256','floor_sha256'].every(k=>hex(n.pins[k]))&&Number.isSafeInteger(n.pins.floor_position)&&n.pins.floor_position>=0&&n.pins.floor_position<=D.MAX_RECORDS,'Invalid leaf pins');
  }else{
   assert.ok(hex(n.roster_sha256)&&hex(n.challenge),'Independent group trust required');
   assert.ok(Array.isArray(n.children)&&n.children.length>=1&&n.children.length<=MAX_CHILDREN,'Child budget');
   let prior='';for(const c of n.children){assert.ok(id(c)&&c>prior,'Child order or duplicate');prior=c;assert.ok(!parents.has(c),'Multiple parents');parents.set(c,n.id);}
  }
 }
 assert.ok(leaves>=1&&leaves<=MAX_LEAVES,'Leaf budget');assert.ok(byId.has(catalog.root_id)&&!parents.has(catalog.root_id),'Invalid root or cycle');
 assert.equal(byId.get(catalog.root_id).kind,'GROUP','Root group required');
 for(const [child] of parents)assert.ok(byId.has(child),'Unknown child');
 const seen=new Set(),active=new Set(),postorder=[];let depth=0;
 function visit(k,d){assert.ok(d<=MAX_DEPTH,'Topology depth budget');assert.ok(!active.has(k),'Topology cycle');assert.ok(!seen.has(k),'Repeated node');seen.add(k);active.add(k);depth=Math.max(depth,d);
  const n=byId.get(k);if(n.kind==='GROUP')for(const c of n.children)visit(c,d+1);active.delete(k);postorder.push(n);}
 visit(catalog.root_id,0);assert.equal(seen.size,byId.size,'Disconnected node or cycle');
 return {postorder,leaves,depth};
}
function catalogDigest(catalog){topology(catalog);return hash('catalog',catalog);}
function groupPayload(catalog_sha256,node,children){
 assert.ok(hex(catalog_sha256)&&node.kind==='GROUP','Invalid group proposal');
 assert.deepEqual(children.map(c=>c.id),node.children,'Group child order mismatch');
 return {schema:'palaco.citadel.recursive-federation-group/1',catalog_sha256,node_id:node.id,children,roster_sha256:node.roster_sha256,challenge:node.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(w,p){exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+'group\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function receiptDigest(r){return hash('receipt',r);}
function leafSummary(node,history){
 assert.equal(history.base.trust.hierarchy_id,node.hierarchy_id,'Leaf hierarchy identity mismatch');
 assert.equal(history.external_base_receipt_sha256,node.base_receipt_sha256,'Leaf base receipt mismatch');assert.deepEqual(history.pins,node.pins,'Leaf pin mismatch');
 const r=D.verifyHistory(history),latest=history.snapshots.at(-1)??history.base;
 return {id:node.id,kind:'LEAF',head_sha256:r.head_sha256,commitment_sha256:hash('leaf',{node,latest_receipt_sha256:latest.external_receipt_sha256,observations:history.external_observations}),federation_count:r.federation_count,registry_count:r.registry_count,record_count:r.record_count};
}
function verifyTree({catalog,external_catalog_sha256,leaf_histories,groups,external_group_receipts,external_root_sha256,excluded_roles}){
 const t=topology(catalog),digest=hash('catalog',catalog);assert.ok(hex(external_catalog_sha256)&&digest===external_catalog_sha256,'Independent topology pin mismatch');
 assert.ok(Array.isArray(leaf_histories)&&leaf_histories.length===t.leaves,'Leaf coverage mismatch');
 assert.ok(Array.isArray(groups)&&groups.length===catalog.nodes.length-t.leaves&&Array.isArray(external_group_receipts)&&external_group_receipts.length===groups.length,'Group coverage mismatch');
 assert.ok(Array.isArray(excluded_roles)&&excluded_roles.length<=256,'Excluded role budget');
 const reservedIds=new Set(),reservedKeys=new Set();
 for(const x of excluded_roles){exact(x,['id','spki_sha256']);assert.ok(id(x.id)&&hex(x.spki_sha256)&&!reservedIds.has(x.id)&&!reservedKeys.has(x.spki_sha256),'Invalid or duplicate excluded role');reservedIds.add(x.id);reservedKeys.add(x.spki_sha256);}
 const leafMap=new Map(),groupMap=new Map(),pinMap=new Map();
 for(const x of leaf_histories){exact(x,['id','history']);assert.ok(!leafMap.has(x.id),'Duplicate leaf evidence');leafMap.set(x.id,x.history);}
 for(const x of groups){exact(x,['id','witnesses','receipt']);assert.ok(!groupMap.has(x.id),'Duplicate group evidence');groupMap.set(x.id,x);}
 for(const x of external_group_receipts){exact(x,['id','receipt_sha256']);assert.ok(hex(x.receipt_sha256)&&!pinMap.has(x.id),'Invalid group receipt pin');pinMap.set(x.id,x.receipt_sha256);}
 const hierarchyIds=new Set(),worlds=new Set(),federations=new Set(),registers=new Set(),jobs=new Set(),receipts=new Set(),admissions=new Set(),challenges=new Set(),roleIds=new Map(),roleKeys=new Map(),summaries=new Map();
 function add(set,k,msg){assert.ok(!set.has(k),msg);set.add(k);}
 function role(m,owner){assert.ok(!roleIds.has(m.id)||roleIds.get(m.id)===owner,'Cross-node signer identity conflict');assert.ok(!roleKeys.has(m.spki_sha256)||roleKeys.get(m.spki_sha256)===owner,'Cross-node signer key conflict');roleIds.set(m.id,owner);roleKeys.set(m.spki_sha256,owner);}
 // Replay all leaves before group signatures, so exclusions cover every descendant.
 for(const n of t.postorder.filter(n=>n.kind==='LEAF')){
  const h=leafMap.get(n.id);assert.ok(h,'Missing leaf evidence');const summary=leafSummary(n,h);summaries.set(n.id,summary);
  add(hierarchyIds,n.hierarchy_id,'Duplicate hierarchy identity');
  const latest=h.snapshots.at(-1)??h.base;
  for(const w of latest.witnesses)role(w,n.id);
  for(const e of latest.trust.excluded_roles){reservedIds.add(e.id);reservedKeys.add(e.spki_sha256);}
  add(challenges,h.base.trust.challenge,'Cross-node challenge replay');for(const r of h.records)add(challenges,r.payload.challenge,'Cross-node challenge replay');
  for(let i=0;i<latest.histories.length;i++){
   const f=latest.histories[i],c=latest.trust.catalog[i],s=f.snapshots.at(-1)??f.base.snapshot;
   add(worlds,c.world_id,'Cross-node world identity conflict');add(federations,c.federation_id,'Cross-node federation identity conflict');
   for(const w of [...f.base.base.policy.checkpoint_witnesses,...s.trust.catalog.flatMap(x=>x.witnesses)])role(w,n.id);
   for(const e of [...f.base.base.policy.excluded_roles,...s.trust.catalog.flatMap(x=>x.policy.excluded_roles)]){reservedIds.add(e.id);reservedKeys.add(e.spki_sha256);}
   for(const q of [...f.base.base.snapshots.map(x=>x.trust.challenge),f.base.challenge,f.base.snapshot.trust.challenge])add(challenges,q,'Cross-node challenge replay');
   add(admissions,f.base.admission.id,'Cross-node admission replay');
   for(const r of f.records){add(challenges,r.payload.change.challenge,'Cross-node challenge replay');add(challenges,r.payload.checkpoint_challenge,'Cross-node challenge replay');if(r.payload.change.kind==='ADMIT')add(admissions,r.payload.change.admission.id,'Cross-node admission replay');}
   for(const reg of s.histories){add(registers,reg.policy.registry_id,'Cross-node registry identity conflict');for(const e of reg.records){add(challenges,e.challenge,'Cross-node challenge replay');add(jobs,e.job_identity,'Cross-node CI job conflict');add(receipts,e.receipt_sha256,'Cross-node receipt replay');}}
  }
 }
 for(const n of t.postorder.filter(n=>n.kind==='GROUP')){
  const g=groupMap.get(n.id);assert.ok(g,'Missing group evidence');assert.equal(governanceDigest(g.witnesses),n.roster_sha256,'Group roster mismatch');
  for(const w of g.witnesses){assert.ok(!reservedIds.has(w.id)&&!reservedKeys.has(w.spki_sha256),'Group witness overlaps excluded role');role(w,n.id);}
  add(challenges,n.challenge,'Cross-node challenge replay');
  const children=n.children.map(c=>summaries.get(c)),p=groupPayload(digest,n,children),r=g.receipt;
  exact(r,['payload','signatures']);assert.deepEqual(r.payload,p,'Group payload mismatch');assert.ok(Array.isArray(r.signatures)&&r.signatures.length===2,'Two group signatures required');
  for(let i=0;i<2;i++){const w=g.witnesses[i],s=r.signatures[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Wrong group signer');assert.equal(s.spki_sha256,w.spki_sha256,'Group key mismatch');
   assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid group signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);assert.ok(crypto.verify(null,messageFor(w,p),crypto.createPublicKey(w.public_key_pem),b),'Group signature rejected');}
  const d=receiptDigest(r);assert.equal(d,pinMap.get(n.id),'Independent group receipt mismatch');
  summaries.set(n.id,{id:n.id,kind:'GROUP',head_sha256:d,commitment_sha256:d,federation_count:children.reduce((a,c)=>a+c.federation_count,0),registry_count:children.reduce((a,c)=>a+c.registry_count,0),record_count:children.reduce((a,c)=>a+c.record_count,0)});
 }
 const root=summaries.get(catalog.root_id);assert.ok(hex(external_root_sha256)&&root.head_sha256===external_root_sha256,'Independent root mismatch');
 assert.equal(root.federation_count,federations.size);assert.equal(root.registry_count,registers.size);assert.equal(root.record_count,jobs.size);
 return Object.freeze({schema:'palaco.citadel.verified-recursive-federation/1',root_sha256:root.head_sha256,catalog_sha256:digest,depth:t.depth,node_count:catalog.nodes.length,leaf_count:t.leaves,group_signatures_verified:groups.length*2,federation_count:federations.size,world_count:worlds.size,registry_count:registers.size,record_count:jobs.size,
 topology_verified:true,declared_cross_node_uniqueness_verified:true,global_completeness_verified:false,scale_load_test_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_DEPTH,MAX_CHILDREN,MAX_NODES,MAX_LEAVES,catalogDigest,groupPayload,messageFor,receiptDigest,leafSummary,verifyTree});
