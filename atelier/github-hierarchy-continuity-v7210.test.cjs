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
const D=require('./github-hierarchy-continuity-v7210.cjs');
function continuity(){
 const x=hierarchy();
 function snapshot(histories,tag,changeCatalog){
  let input=x.context(histories,{challenge:sha(tag)});
  if(changeCatalog){const catalog=changeCatalog(input.trust.catalog);input={...input,trust:{...input.trust,catalog,catalog_sha256:H.catalogDigest(catalog)}};}
  const payload=H.payloadFor(input),signatures=x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,H.messageFor(k.member,payload),k.privateKey).toString('base64url')}));
  const receipt={payload,signatures};return {...input,receipt,external_receipt_sha256:H.receiptDigest(receipt),external_observations:[]};
 }
 const base=snapshot([x.a.t0,x.b.t0],'upper-zero'),a=snapshot([x.a.s1.t,x.b.s1.t],'upper-one'),b=snapshot([x.a.s2.t,x.b.s2.t],'upper-two');
 const external_base_receipt_sha256=base.external_receipt_sha256,g=D.genesisFor(base,external_base_receipt_sha256);
 const t0={base,external_base_receipt_sha256,records:[],snapshots:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,s){const payload=D.proposal({history:t,snapshot:s}),signatures=x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,D.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,signatures},head=D.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,snapshots:[...t.snapshots,s],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const s1=next(t0,a),s2=next(s1.t,b);return {x,base,a,b,t0,s1,s2,snapshot,next};
}
function privateDisk(fn){const os=require('node:os'),d=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-v7210-'));try{fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
test('v7.210 two signed successors preserve member histories and worlds',()=>{const x=continuity(),r=D.verifyHistory(x.s2.t);assert.equal(r.position,2);assert.equal(r.federation_count,2);assert.equal(r.registry_count,8);assert.equal(r.record_count,6);assert.equal(r.continuity_signatures_verified,4);assert.equal(r.authorization,'DENY');assert.equal(r.recursive_scale_verified,false);});
test('v7.210 independent base receipt mandatory',()=>{const x=continuity();assert.throws(()=>D.verifyHistory({...x.t0,external_base_receipt_sha256:'0'.repeat(64)}),/base receipt mismatch/);});
test('v7.210 no-op and hierarchy challenge replay refused',()=>{const x=continuity();assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.a}),/Hierarchy challenge replay/);assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.snapshot(x.a.histories,'fresh-no-op')}),/advance evidence/);});
test('v7.210 immutable world identities and catalog coverage',()=>{const x=continuity();assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.snapshot(x.b.histories,'changed-world',c=>[{...c[0],world_id:'other-world'},c[1]])}),/world or federation identity changed/);assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.snapshot([x.x.a.s2.t],'omitted')}),/catalog size changed/);});
test('v7.210 historical rollback refused',()=>{const x=continuity();assert.throws(()=>D.proposal({history:x.s2.t,snapshot:x.snapshot(x.a.histories,'rollback')}),/Federation rollback/);});
test('v7.210 independently valid alternative base cannot replace history',()=>{const x=continuity(),a=scoped('alpha',0);assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.snapshot([a.s2.t,x.x.b.s2.t],'replacement')}),/identity changed|genesis changed|base changed/);});
test('v7.210 member floor rollback refused',()=>{const x=continuity(),a=x.x.a.s2.t,b={...a,pins:{...a.pins,floor_position:0,floor_sha256:a.pins.genesis_sha256}};assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.snapshot([b,x.x.b.s2.t],'floor-rollback')}),/floor rollback/);});
test('v7.210 both continuity signatures and distinct signing domain required',()=>{const x=continuity(),r=x.s1.r;assert.throws(()=>D.verifyHistory({...x.s1.t,records:[{...r,signatures:r.signatures.slice(0,1)}]}),/Two continuity/);assert.throws(()=>D.verifyHistory({...x.s1.t,records:[{...r,signatures:x.a.receipt.signatures}]}),/signature rejected/);});
test('v7.210 historical floor and split-view observation independently checked',()=>{const x=continuity();assert.throws(()=>D.verifyHistory({...x.s2.t,pins:{...x.s2.t.pins,floor_sha256:'0'.repeat(64)}}),/Floor mismatch/);assert.throws(()=>D.verifyHistory({...x.s2.t,external_observations:[{position:1,record_sha256:D.recordDigest(x.s2.r)}]}),/Conflicting continuity/);});
test('v7.210 local immutable append and recovery',()=>privateDisk(d=>{const x=continuity();D.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});const f=path.join(d,'hierarchy-continuity-0001.json'),old=fs.readFileSync(f);D.append({directory:d,record:x.s2.r,trust:x.s2.t,previous_trust:x.s1.t});assert.deepEqual(fs.readFileSync(f),old);assert.equal(D.recover({directory:d,trust:x.s2.t}).position,2);}));
test('v7.210 failed append retains exclusive lock and old evidence',()=>privateDisk(d=>{const x=continuity();D.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});assert.throws(()=>D.append({directory:d,record:x.s2.r,trust:x.s2.t}),/previous anchors/);assert.equal(D.recover({directory:d,trust:x.s1.t}).writer_lock_present,true);}));
