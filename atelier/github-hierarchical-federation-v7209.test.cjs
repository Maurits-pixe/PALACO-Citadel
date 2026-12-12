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
function hierarchy(){
 const a=scoped('alpha',0),b=scoped('bravo',20),keys=[upperKey('upper-a'),upperKey('upper-b')],witnesses=keys.map(k=>k.member);
 function context(histories,extra={}){
  const catalog=histories.map((h,i)=>({federation_id:h.base.base.policy.federation_id,world_id:'world-'+(i+1),base_receipt_sha256:h.external_base_receipt_sha256,pins:h.pins}));
  const trust={hierarchy_id:'demo-hierarchy',catalog,catalog_sha256:H.catalogDigest(catalog),witness_roster_sha256:governanceDigest(witnesses),challenge:sha('upper-challenge'),excluded_roles:[],...extra};return {histories,witnesses,trust};
 }
 const input=context([a.s2.t,b.s2.t]),payload=H.payloadFor(input);
 const signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,H.messageFor(k.member,payload),k.privateKey).toString('base64url')}));
 const receipt={payload,signatures};return {a,b,keys,context,input,receipt,verified:{...input,receipt,external_receipt_sha256:H.receiptDigest(receipt),external_observations:[]}};
}
test('v7.209 two independently replayed federations bind eight registers and six evidence records',()=>{const x=hierarchy(),r=H.verifyHierarchy(x.verified);assert.equal(r.federation_count,2);assert.equal(r.registry_count,8);assert.equal(r.record_count,6);assert.equal(r.admission_count,4);assert.equal(r.hierarchy_signatures_verified,2);assert.equal(r.authorization,'DENY');assert.equal(r.scale_load_test_verified,false);});
test('v7.209 cross-federation CI job conflict rejected',()=>{const x=hierarchy(),b=scoped('bravo',0);assert.throws(()=>H.payloadFor(x.context([x.a.s2.t,b.s2.t])),/CI job conflict/);});
test('v7.209 cross-federation historical challenge replay rejected',()=>{const x=hierarchy(),b=scoped('bravo',20,'alpha');assert.throws(()=>H.payloadFor(x.context([x.a.s2.t,b.s2.t])),/Cross-federation challenge replay/);});
test('v7.209 omitted, reordered or duplicate federations refused',()=>{const x=hierarchy();assert.throws(()=>H.payloadFor({...x.input,histories:[x.a.s2.t]}),/coverage mismatch/);assert.throws(()=>H.payloadFor({...x.input,histories:[x.b.s2.t,x.a.s2.t]}),/identity mismatch/);assert.throws(()=>x.context([x.a.s2.t,x.a.s2.t]),/order or duplicate/);});
test('v7.209 world identity cannot repeat within independently pinned catalog',()=>{const x=hierarchy(),c=x.input.trust.catalog;assert.throws(()=>H.catalogDigest([c[0],{...c[1],world_id:c[0].world_id}]),/world identity/);});
test('v7.209 external catalog and member pins mandatory',()=>{const x=hierarchy();assert.throws(()=>H.payloadFor({...x.input,trust:{...x.input.trust,catalog_sha256:'0'.repeat(64)}}),/catalog mismatch/);assert.throws(()=>H.payloadFor({...x.input,histories:[{...x.a.s2.t,pins:{...x.a.s2.t.pins,head_sha256:'0'.repeat(64)}},x.b.s2.t]}),/Federation pin mismatch/);});
test('v7.209 upper witness cannot reuse member key or identity',()=>{const x=hierarchy(),witnesses=[x.a.base.base.policy.checkpoint_witnesses[0],x.keys[1].member].sort((a,b)=>a.id<b.id?-1:1);assert.throws(()=>H.payloadFor({...x.input,witnesses,trust:{...x.input.trust,witness_roster_sha256:governanceDigest(witnesses)}}),/overlaps member role/);});
test('v7.209 upper challenge cannot reuse historical membership challenge',()=>{const x=hierarchy();assert.throws(()=>H.payloadFor({...x.input,trust:{...x.input.trust,challenge:x.a.s1.r.payload.change.challenge}}),/overlaps history/);});
test('v7.209 both upper signatures and exact index mandatory',()=>{const x=hierarchy();assert.throws(()=>H.verifyHierarchy({...x.verified,receipt:{...x.receipt,signatures:x.receipt.signatures.slice(0,1)}}),/Two hierarchy/);assert.throws(()=>H.verifyHierarchy({...x.verified,receipt:{...x.receipt,payload:{...x.receipt.payload,index_sha256:'0'.repeat(64)}}}),/payload mismatch/);});
test('v7.209 independent receipt and observations fail closed',()=>{const x=hierarchy();assert.throws(()=>H.verifyHierarchy({...x.verified,external_receipt_sha256:'0'.repeat(64)}),/receipt mismatch/);assert.throws(()=>H.verifyHierarchy({...x.verified,external_observations:[{...x.receipt,payload:{...x.receipt.payload,record_count:0}}]}),/Conflicting hierarchy/);});
test('v7.209 hierarchy bounds retained without asserting load capacity',()=>{assert.equal(H.MAX_FEDERATIONS,8);assert.equal(H.MAX_REGISTRIES,64);assert.equal(H.MAX_RECORDS,2048);assert.throws(()=>H.catalogDigest([]),/catalog budget/);});
