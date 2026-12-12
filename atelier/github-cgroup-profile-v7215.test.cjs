'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const C=require('./github-cross-registry-checkpoint-v7205.cjs'),R=require('./github-durable-differential-witness-v7204.cjs'),W=require('./github-portable-differential-witness-v7203.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const original=fs.readFileSync(path.join(__dirname,'evidence-v7202','v7201-log-excerpt.json')),originalPins=require('./evidence-v7202/v7201-pins.json');

function scoped(ns,offset,challengeNamespace=ns){
function key(id){id=ns+'-'+id;const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
function sign(keys,message){return keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,message(k.member),k.privateKey).toString('base64url')}));}
function fixture(){
 const source=[key('source-a'),key('source-b')],cp=[key('checkpoint-a'),key('checkpoint-b')],witnesses=source.map(k=>k.member),checkpoint_witnesses=cp.map(k=>k.member);
 function registry(id,tag,delta,empty=false){
  const policy={registry_id:id,witness_roster_sha256:governanceDigest(witnesses),excluded_roles:[]},g=R.genesisFor(policy);
  const h={policy,records:[],anchors:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
  if(empty)return h;
  // Only test fixtures use altered CI job IDs and synthetic witness keys.
  const e=JSON.parse(original);e.job_id+=delta+offset;const excerpt_bytes=Buffer.from(JSON.stringify(e)+'\n');
  const trust={excerpt_pins:{...originalPins,job_id:e.job_id,excerpt_sha256:sha(excerpt_bytes)},witness_roster_sha256:policy.witness_roster_sha256,challenge:sha(challengeNamespace+tag),excluded_roles:[]};
  const payload=W.payloadFor({excerpt_bytes,witnesses,trust}),receipt={payload,signatures:sign(source,m=>W.messageFor(m,payload))};
  const bytes=W.encodeBundle({excerpt_bytes,witnesses,receipt,trust}),anchor={trust,bundle_sha256:sha(bytes),receipt_sha256:W.receiptDigest(receipt)};
  const r=R.proposal({history:h,bundle_bytes:bytes,anchor}),head=R.recordDigest(r);
  return {...h,records:[r],anchors:[anchor],pins:{...h.pins,head_sha256:head,floor_position:1,floor_sha256:head}};
 }
 function context(histories,extra={}){
  const catalog=histories.map(h=>({policy:h.policy,witnesses,pins:h.pins}));
  const trust={catalog,catalog_sha256:C.catalogDigest(catalog),checkpoint_roster_sha256:governanceDigest(checkpoint_witnesses),challenge:sha(challengeNamespace+'checkpoint-challenge'),excluded_roles:[],...extra};
  return {histories,checkpoint_witnesses,trust};
 }
 const a=registry((ns+'-registry-a'),'challenge-a',0),b=registry((ns+'-registry-b'),'challenge-b',1),input=context([a,b]);
 const payload=C.payloadFor(input),receipt={payload,signatures:sign(cp,m=>C.messageFor(m,payload))},verified={...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};
 return {a,b,source,cp,registry,context,input,receipt,verified};
}
const S=require('./github-federation-checkpoint-succession-v7206.cjs'),os=require('node:os');
function chain(){
 const x=fixture(),empty=x.registry((ns+'-registry-b'),'unused',0,true);
 function snapshot(histories,tag){const input=x.context(histories,{challenge:sha(challengeNamespace+tag)}),payload=C.payloadFor(input),receipt={payload,signatures:sign(x.cp,m=>C.messageFor(m,payload))};return {...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};}
 const a=snapshot([x.a,empty],'cp-one'),b=snapshot([x.a,x.b],'cp-two'),policy={federation_id:(ns+'-federation'),catalog:a.trust.catalog.map(c=>({policy:c.policy,witnesses:c.witnesses})),checkpoint_witnesses:a.checkpoint_witnesses,excluded_roles:[]};
 const g=S.genesisFor(policy),t0={policy,records:[],snapshots:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,s){const payload=S.proposal({history:t,snapshot:s}),r={payload,signatures:sign(x.cp,m=>S.messageFor(m,payload))},head=S.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,snapshots:[...t.snapshots,s],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const s1=next(t0,a),s2=next(s1.t,b);return {x,a,b,empty,policy,t0,s1,s2,snapshot,next};
}
function disk(fn){const d=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-v7206-'));try{fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
const A=require('./github-federation-admission-v7207.cjs');
function admissionFixture(){
 const x=chain(),base=x.s2.t,incoming=[key('new-source-a'),key('new-source-b')],witnesses=incoming.map(k=>k.member);
 const policy={registry_id:(ns+'-registry-c'),witness_roster_sha256:governanceDigest(witnesses),excluded_roles:[]},g=R.genesisFor(policy);
 const h={policy,records:[],anchors:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function snapshot(histories=[...x.b.histories,h],newWitnesses=witnesses,tag='admission-checkpoint'){
  const catalog=histories.map(h=>({policy:h.policy,witnesses:h.policy.registry_id===(ns+'-registry-c')?newWitnesses:x.b.trust.catalog[0].witnesses,pins:h.pins}));
  const trust={...x.b.trust,catalog,catalog_sha256:C.catalogDigest(catalog),challenge:sha(challengeNamespace+tag)},input={histories,checkpoint_witnesses:x.b.checkpoint_witnesses,trust};
  const payload=C.payloadFor(input),receipt={payload,signatures:sign(x.x.cp,m=>C.messageFor(m,payload))};
  return {...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};
 }
 const admission={id:(ns+'-admission-one'),registry_id:policy.registry_id,evidence_sha256:sha(challengeNamespace+'synthetic admission evidence')},input={base,external_base_head_sha256:base.pins.head_sha256,snapshot:snapshot(),admission,external_admission:{...admission},challenge:sha(challengeNamespace+'admission-challenge')};
 const payload=A.payloadFor(input),receipt={payload,signatures:{checkpoint:sign(x.x.cp,m=>A.messageFor('checkpoint',m,payload)),incoming:sign(incoming,m=>A.messageFor('incoming',m,payload))}};
 return {x,h,incoming,witnesses,snapshot,input,receipt,verified:{...input,receipt,external_receipt_sha256:A.receiptDigest(receipt),external_observations:[]}};
}
const M=require('./github-federation-membership-v7208.cjs');
function membership(){
 const x=admissionFixture(),base=x.verified,external_base_receipt_sha256=base.external_receipt_sha256,cp=x.x.x.cp;
 const newKeys=[key('new-d-a'),key('new-d-b')],witnesses=newKeys.map(k=>k.member),policy={registry_id:(ns+'-registry-d'),witness_roster_sha256:governanceDigest(witnesses),excluded_roles:[]},g=R.genesisFor(policy);
 const h={policy,records:[],anchors:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function snapshot(histories,tag,roster=witnesses){
  const catalog=histories.map(h=>({policy:h.policy,witnesses:h.policy.registry_id===(ns+'-registry-d')?roster:base.snapshot.trust.catalog.find(c=>c.policy.registry_id===h.policy.registry_id).witnesses,pins:h.pins}));
  const trust={...base.snapshot.trust,catalog,catalog_sha256:C.catalogDigest(catalog),challenge:sha(challengeNamespace+tag)},input={histories,checkpoint_witnesses:base.snapshot.checkpoint_witnesses,trust};
  const payload=C.payloadFor(input),receipt={payload,signatures:sign(cp,m=>C.messageFor(m,payload))};return {...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};
 }
 const genesis=M.genesisFor(base,external_base_receipt_sha256),t0={base,external_base_receipt_sha256,records:[],snapshots:[],external_admissions:[],pins:{genesis_sha256:genesis,head_sha256:genesis,floor_position:0,floor_sha256:genesis},external_observations:[]};
 const admission={id:(ns+'-admission-two'),registry_id:(ns+'-registry-d'),evidence_sha256:sha(challengeNamespace+'fixture admission two')},change={kind:'ADMIT',challenge:sha(challengeNamespace+'membership-one'),admission};
 const a=snapshot([...base.snapshot.histories,h],'membership-cp-one');
 function next(t,s,c,anchor,keys){
  const payload=M.proposal({history:t,snapshot:s,change:c,external_admission:anchor}),signatures={checkpoint:sign(cp,m=>M.messageFor('checkpoint',m,payload))};
  if(keys)signatures.incoming=sign(keys,m=>M.messageFor('incoming',m,payload));
  const r={payload,signatures},head=M.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,snapshots:[...t.snapshots,s],external_admissions:[...t.external_admissions,anchor],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const s1=next(t0,a,change,admission,newKeys);
 // Populate registry D with synthetic job metadata using its own witness keys.
 function grow(tag='source-d',delta=3){
  const e=JSON.parse(original);e.job_id+=delta+offset;const excerpt_bytes=Buffer.from(JSON.stringify(e)+'\n');
  const trust={excerpt_pins:{...originalPins,job_id:e.job_id,excerpt_sha256:sha(excerpt_bytes)},witness_roster_sha256:policy.witness_roster_sha256,challenge:sha(challengeNamespace+tag),excluded_roles:[]};
  const payload=W.payloadFor({excerpt_bytes,witnesses,trust}),receipt={payload,signatures:sign(newKeys,m=>W.messageFor(m,payload))};
  const bytes=W.encodeBundle({excerpt_bytes,witnesses,receipt,trust}),anchor={trust,bundle_sha256:sha(bytes),receipt_sha256:W.receiptDigest(receipt)};
  const r=R.proposal({history:h,bundle_bytes:bytes,anchor}),head=R.recordDigest(r);return {...h,records:[r],anchors:[anchor],pins:{...h.pins,head_sha256:head,floor_position:1,floor_sha256:head}};
 }
 const b=snapshot([...base.snapshot.histories,grow()],'membership-cp-two'),advance={kind:'ADVANCE',challenge:sha(challengeNamespace+'membership-two')},s2=next(s1.t,b,advance,null);
 return {x,base,h,newKeys,t0,a,b,change,advance,s1,s2,snapshot,grow};
}

return membership();
}

const H=require('./github-hierarchical-federation-v7209.cjs');
function upperKey(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
const D=require('./github-hierarchy-continuity-v7210.cjs'),T=require('./github-recursive-federation-v7211.cjs');
function leaf(ns,offset,world=ns+'-world',challengeNamespace=ns){
 const m=scoped(ns,offset,challengeNamespace),h=m.s2.t,keys=[upperKey(ns+'-upper-a'),upperKey(ns+'-upper-b')],witnesses=keys.map(k=>k.member);
 const catalog=[{federation_id:h.base.base.policy.federation_id,world_id:world,base_receipt_sha256:h.external_base_receipt_sha256,pins:h.pins}];
 const trust={hierarchy_id:ns+'-hierarchy',catalog,catalog_sha256:H.catalogDigest(catalog),witness_roster_sha256:governanceDigest(witnesses),challenge:sha(ns+'-upper-challenge'),excluded_roles:[]},input={histories:[h],witnesses,trust};
 const payload=H.payloadFor(input),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,H.messageFor(k.member,payload),k.privateKey).toString('base64url')}));
 const receipt={payload,signatures},base={...input,receipt,external_receipt_sha256:H.receiptDigest(receipt),external_observations:[]};
 const g=D.genesisFor(base,base.external_receipt_sha256),history={base,external_base_receipt_sha256:base.external_receipt_sha256,records:[],snapshots:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 return {node:{id:ns+'-leaf',kind:'LEAF',hierarchy_id:trust.hierarchy_id,base_receipt_sha256:base.external_receipt_sha256,pins:history.pins},history};
}
function tree(a=leaf('alpha',0),b=leaf('bravo',20)){
 const branchKeys=[upperKey('branch-a'),upperKey('branch-b')],rootKeys=[upperKey('root-a'),upperKey('root-b')];
 function group(id,children,keys){return {id,kind:'GROUP',children,roster_sha256:governanceDigest(keys.map(k=>k.member)),challenge:sha(id+'-challenge')};}
 const branch=group('middle-group',[b.node.id],branchKeys),root=group('root-group',[a.node.id,branch.id].sort(),rootKeys);
 const catalog={root_id:root.id,nodes:[a.node,b.node,branch,root].sort((a,b)=>a.id<b.id?-1:1)},digest=T.catalogDigest(catalog);
 function signed(node,children,keys){
  const payload=T.groupPayload(digest,node,children),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,T.messageFor(k.member,payload),k.privateKey).toString('base64url')}));
  const receipt={payload,signatures},d=T.receiptDigest(receipt);return {entry:{id:node.id,witnesses:keys.map(k=>k.member),receipt},pin:{id:node.id,receipt_sha256:d},summary:{id:node.id,kind:'GROUP',head_sha256:d,commitment_sha256:d,federation_count:children.reduce((s,c)=>s+c.federation_count,0),registry_count:children.reduce((s,c)=>s+c.registry_count,0),record_count:children.reduce((s,c)=>s+c.record_count,0)}};
 }
 const m=signed(branch,[T.leafSummary(b.node,b.history)],branchKeys),r=signed(root,[T.leafSummary(a.node,a.history),m.summary],rootKeys);
 return {catalog,external_catalog_sha256:digest,leaf_histories:[{id:a.node.id,history:a.history},{id:b.node.id,history:b.history}],groups:[m.entry,r.entry],external_group_receipts:[m.pin,r.pin],external_root_sha256:r.pin.receipt_sha256,excluded_roles:[]};
}
const G=require('./github-recursive-resource-governance-v7212.cjs');
function bundle(t=tree()){
 const bytes=Buffer.from(JSON.stringify({schema:'palaco.citadel.recursive-evidence-envelope/1',tree:t})+'\n');
 const anchors={bundle_sha256:sha(bytes),policy_sha256:G.policyDigest(),catalog_sha256:t.external_catalog_sha256,root_sha256:t.external_root_sha256,excluded_roles_sha256:G.exclusionsDigest(t.excluded_roles),group_pins_sha256:G.groupPinsDigest(t.external_group_receipts)};
 return {bytes,anchors,t};
}
function raw(bytes,anchors){return G.verifyBundle(bytes,{...anchors,bundle_sha256:sha(bytes)});}
const CG=require('./github-cgroup-controls-v7215.cjs'),P=require('./github-cgroup-profile-v7215.cjs'),OS=require('./github-os-resource-profile-v7214.cjs');
test('v7.215 dedicated cgroup path mandatory, no fallback',()=>{const x=bundle();for(const d of ['/sys/fs/cgroup','/tmp','relative',undefined])assert.throws(()=>P.verifyContained(x.bytes,x.anchors,{delegated_cgroup:d}),/delegated|subtree|cgroup|ENOENT/i);});
test('v7.215 ordinary filesystem cannot impersonate delegated cgroup',()=>{assert.throws(()=>CG.checkParent('/tmp'),/subtree/);assert.throws(()=>CG.checkParent('/sys/fs/cgroup/../cgroup'),/canonical/);});
test('v7.215 kernel profile policy fixes resource ceilings',()=>{assert.equal(CG.LIMITS.memory_bytes,512*1024**2);assert.equal(CG.LIMITS.swap_bytes,0);assert.equal(CG.LIMITS.pids,64);assert.equal(CG.LIMITS.cpu_quota_us,CG.LIMITS.cpu_period_us);assert.notEqual(P.runtimePolicyDigest(),OS.runtimePolicyDigest());});
test('v7.215 anchor rejection precedes cgroup creation',()=>{const x=bundle();assert.throws(()=>P.verifyContained(x.bytes,{...x.anchors,bundle_sha256:'0'.repeat(64)},{delegated_cgroup:'/tmp'}),/bundle digest mismatch/);});
test('v7.215 no caller-selected program or resource override',()=>{const x=bundle();assert.throws(()=>P.verifyContained(x.bytes,x.anchors,{delegated_cgroup:'/tmp',memory_bytes:1}),/Unexpected runtime fields/);assert.throws(()=>P.verifyContained(x.bytes,x.anchors,{delegated_cgroup:'/tmp',timeout_ms:0}),/wall-time budget/);});
test('v7.215 actual delegated cgroup verification and cleanup',{skip:!process.env.PALACO_DELEGATED_CGROUP?'No explicitly delegated writable cgroup supplied':false},()=>{const x=bundle(),p=process.env.PALACO_DELEGATED_CGROUP,before=fs.readdirSync(p).filter(n=>n.startsWith('palaco-v7215-')).sort(),r=P.verifyContained(x.bytes,x.anchors,{delegated_cgroup:p});assert.equal(r.cgroup_memory_limit_configured,true);assert.equal(r.cgroup_metrics.empty_after_worker,true);assert.ok(r.cgroup_metrics.memory_peak_bytes<=CG.LIMITS.memory_bytes);assert.equal(r.authorization,'DENY');assert.deepEqual(fs.readdirSync(p).filter(n=>n.startsWith('palaco-v7215-')).sort(),before);});
test('v7.215 repeat kernel-profile benchmark reports individual measurements without scale extrapolation',t=>{const x=bundle(),runs=[];for(let i=0;i<3;i++){const r=OS.verifyProfile(x.bytes,x.anchors);assert.equal(r.scale_load_test_verified,false);runs.push({wall_ms:r.observed_wall_ms,peak_rss_kib:r.kernel_metrics.max_rss_kib,cpu_us:r.kernel_metrics.user_cpu_us+r.kernel_metrics.system_cpu_us});}t.diagnostic(JSON.stringify({profile:'v7214-not-cgroup',evidence_bytes:x.bytes.length,runs}));});
