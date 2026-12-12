'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const C=require('./github-cross-registry-checkpoint-v7205.cjs'),R=require('./github-durable-differential-witness-v7204.cjs'),W=require('./github-portable-differential-witness-v7203.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const original=fs.readFileSync(path.join(__dirname,'evidence-v7202','v7201-log-excerpt.json')),originalPins=require('./evidence-v7202/v7201-pins.json');
function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
function sign(keys,message){return keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,message(k.member),k.privateKey).toString('base64url')}));}
function fixture(){
 const source=[key('source-a'),key('source-b')],cp=[key('checkpoint-a'),key('checkpoint-b')],witnesses=source.map(k=>k.member),checkpoint_witnesses=cp.map(k=>k.member);
 function registry(id,tag,delta,empty=false){
  const policy={registry_id:id,witness_roster_sha256:governanceDigest(witnesses),excluded_roles:[]},g=R.genesisFor(policy);
  const h={policy,records:[],anchors:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
  if(empty)return h;
  // Only test fixtures use altered CI job IDs and synthetic witness keys.
  const e=JSON.parse(original);e.job_id+=delta;const excerpt_bytes=Buffer.from(JSON.stringify(e)+'\n');
  const trust={excerpt_pins:{...originalPins,job_id:e.job_id,excerpt_sha256:sha(excerpt_bytes)},witness_roster_sha256:policy.witness_roster_sha256,challenge:sha(tag),excluded_roles:[]};
  const payload=W.payloadFor({excerpt_bytes,witnesses,trust}),receipt={payload,signatures:sign(source,m=>W.messageFor(m,payload))};
  const bytes=W.encodeBundle({excerpt_bytes,witnesses,receipt,trust}),anchor={trust,bundle_sha256:sha(bytes),receipt_sha256:W.receiptDigest(receipt)};
  const r=R.proposal({history:h,bundle_bytes:bytes,anchor}),head=R.recordDigest(r);
  return {...h,records:[r],anchors:[anchor],pins:{...h.pins,head_sha256:head,floor_position:1,floor_sha256:head}};
 }
 function context(histories,extra={}){
  const catalog=histories.map(h=>({policy:h.policy,witnesses,pins:h.pins}));
  const trust={catalog,catalog_sha256:C.catalogDigest(catalog),checkpoint_roster_sha256:governanceDigest(checkpoint_witnesses),challenge:sha('checkpoint-challenge'),excluded_roles:[],...extra};
  return {histories,checkpoint_witnesses,trust};
 }
 const a=registry('registry-a','challenge-a',0),b=registry('registry-b','challenge-b',1),input=context([a,b]);
 const payload=C.payloadFor(input),receipt={payload,signatures:sign(cp,m=>C.messageFor(m,payload))},verified={...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};
 return {a,b,source,cp,registry,context,input,receipt,verified};
}
const S=require('./github-federation-checkpoint-succession-v7206.cjs'),os=require('node:os');
function chain(){
 const x=fixture(),empty=x.registry('registry-b','unused',0,true);
 function snapshot(histories,tag){const input=x.context(histories,{challenge:sha(tag)}),payload=C.payloadFor(input),receipt={payload,signatures:sign(x.cp,m=>C.messageFor(m,payload))};return {...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};}
 const a=snapshot([x.a,empty],'cp-one'),b=snapshot([x.a,x.b],'cp-two'),policy={federation_id:'demo-federation',catalog:a.trust.catalog.map(c=>({policy:c.policy,witnesses:c.witnesses})),checkpoint_witnesses:a.checkpoint_witnesses,excluded_roles:[]};
 const g=S.genesisFor(policy),t0={policy,records:[],snapshots:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,s){const payload=S.proposal({history:t,snapshot:s}),r={payload,signatures:sign(x.cp,m=>S.messageFor(m,payload))},head=S.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,snapshots:[...t.snapshots,s],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const s1=next(t0,a),s2=next(s1.t,b);return {x,a,b,empty,policy,t0,s1,s2,snapshot,next};
}
function disk(fn){const d=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-v7206-'));try{fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
const A=require('./github-federation-admission-v7207.cjs');
function admissionFixture(){
 const x=chain(),base=x.s2.t,incoming=[key('new-source-a'),key('new-source-b')],witnesses=incoming.map(k=>k.member);
 const policy={registry_id:'registry-c',witness_roster_sha256:governanceDigest(witnesses),excluded_roles:[]},g=R.genesisFor(policy);
 const h={policy,records:[],anchors:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function snapshot(histories=[...x.b.histories,h],newWitnesses=witnesses,tag='admission-checkpoint'){
  const catalog=histories.map(h=>({policy:h.policy,witnesses:h.policy.registry_id==='registry-c'?newWitnesses:x.b.trust.catalog[0].witnesses,pins:h.pins}));
  const trust={...x.b.trust,catalog,catalog_sha256:C.catalogDigest(catalog),challenge:sha(tag)},input={histories,checkpoint_witnesses:x.b.checkpoint_witnesses,trust};
  const payload=C.payloadFor(input),receipt={payload,signatures:sign(x.x.cp,m=>C.messageFor(m,payload))};
  return {...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};
 }
 const admission={id:'admission-one',registry_id:policy.registry_id,evidence_sha256:sha('synthetic admission evidence')},input={base,external_base_head_sha256:base.pins.head_sha256,snapshot:snapshot(),admission,external_admission:{...admission},challenge:sha('admission-challenge')};
 const payload=A.payloadFor(input),receipt={payload,signatures:{checkpoint:sign(x.x.cp,m=>A.messageFor('checkpoint',m,payload)),incoming:sign(incoming,m=>A.messageFor('incoming',m,payload))}};
 return {x,h,incoming,witnesses,snapshot,input,receipt,verified:{...input,receipt,external_receipt_sha256:A.receiptDigest(receipt),external_observations:[]}};
}
test('v7.207 single empty registry admitted with four distinct-role signatures',()=>{const x=admissionFixture(),r=A.verifyAdmission(x.verified);assert.equal(r.registry_count,3);assert.equal(r.admission_signatures_verified,4);assert.equal(r.historical_evidence_preserved,true);assert.equal(r.authorization,'DENY');assert.equal(r.admission_history_continuity_verified,false);});
test('v7.207 independent predecessor and admission evidence mandatory',()=>{const x=admissionFixture();assert.throws(()=>A.payloadFor({...x.input,external_base_head_sha256:'0'.repeat(64)}),/base head mismatch/);assert.throws(()=>A.payloadFor({...x.input,external_admission:{...x.input.admission,evidence_sha256:'0'.repeat(64)}}),/admission anchor mismatch/);});
test('v7.207 no existing identity reuse',()=>{const x=admissionFixture(),admission={...x.input.admission,registry_id:'registry-a'};assert.throws(()=>A.payloadFor({...x.input,admission,external_admission:admission}),/already registered/);});
test('v7.207 existing registry cannot disappear',()=>{const x=admissionFixture();assert.throws(()=>A.payloadFor({...x.input,snapshot:x.snapshot([x.x.b.histories[0],x.h])}),/Exactly one/);});
test('v7.207 existing evidence cannot be replaced or rolled back',()=>{const x=admissionFixture(),replacement=x.x.x.registry('registry-a','replacement',3);assert.throws(()=>A.payloadFor({...x.input,snapshot:x.snapshot([replacement,x.x.b.histories[1],x.h])}),/Historical catalog entry changed/);});
test('v7.207 incoming roster cannot reuse historical source keys',()=>{const x=admissionFixture(),w=x.x.b.trust.catalog[0].witnesses,policy={...x.h.policy,witness_roster_sha256:governanceDigest(w)},g=R.genesisFor(policy),h={...x.h,policy,pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g}};assert.throws(()=>A.payloadFor({...x.input,snapshot:x.snapshot([...x.x.b.histories,h],w)}),/overlaps historical role/);});
test('v7.207 historical challenge reuse blocked in both domains',()=>{const x=admissionFixture();assert.throws(()=>A.payloadFor({...x.input,challenge:x.x.a.trust.challenge}),/Admission challenge replay/);assert.throws(()=>A.payloadFor({...x.input,snapshot:x.snapshot(undefined,undefined,'cp-one')}),/checkpoint challenge replay/);});
test('v7.207 both signature pairs mandatory and signing roles distinct',()=>{const x=admissionFixture();for(const k of ['checkpoint','incoming'])assert.throws(()=>A.verifyAdmission({...x.verified,receipt:{...x.receipt,signatures:{...x.receipt.signatures,[k]:[]}}}),/Two admission/);const s=sign(x.incoming,m=>A.messageFor('checkpoint',m,x.receipt.payload));assert.throws(()=>A.verifyAdmission({...x.verified,receipt:{...x.receipt,signatures:{...x.receipt.signatures,incoming:s}}}),/signature rejected/);});
test('v7.207 signed successor and independent receipt pins enforced',()=>{const x=admissionFixture();assert.throws(()=>A.verifyAdmission({...x.verified,receipt:{...x.receipt,payload:{...x.receipt.payload,next_policy_genesis_sha256:'0'.repeat(64)}}}),/payload mismatch/);assert.throws(()=>A.verifyAdmission({...x.verified,external_receipt_sha256:'0'.repeat(64)}),/receipt mismatch/);});
test('v7.207 conflicting observation refused and valid repeated replay stays review only',()=>{const x=admissionFixture();assert.equal(A.verifyAdmission({...x.verified,external_observations:[x.receipt]}).release_approved,false);assert.throws(()=>A.verifyAdmission({...x.verified,external_observations:[{...x.receipt,payload:{...x.receipt.payload,authorization:'ALLOW'}}]}),/Conflicting admission/);});
