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
test('v7.206 two signed checkpoints preserve catalog and advance evidence',()=>{const x=chain(),r=S.verifyHistory(x.s2.t);assert.equal(r.position,2);assert.equal(r.record_count,2);assert.equal(r.succession_signatures_verified,4);assert.equal(r.checkpoint_signatures_verified,4);assert.equal(r.global_registry_completeness_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.206 no-op checkpoint and checkpoint replay rejected',()=>{const x=chain();assert.throws(()=>S.proposal({history:x.s1.t,snapshot:x.a}),/Checkpoint challenge replay/);assert.throws(()=>S.proposal({history:x.s1.t,snapshot:x.snapshot([x.x.a,x.empty],'fresh')}),/advance evidence/);});
test('v7.206 missing register or catalog policy change refused',()=>{const x=chain();assert.throws(()=>S.proposal({history:x.s1.t,snapshot:x.snapshot([x.x.a],'omitted')}),/catalog changed/);});
test('v7.206 historical registry rollback refused',()=>{const x=chain();assert.throws(()=>S.proposal({history:x.s2.t,snapshot:x.snapshot([x.x.a,x.empty],'rollback')}),/Registry rollback/);});
test('v7.206 valid replacement at same position cannot rewrite historical prefix',()=>{const x=chain(),replacement=x.x.registry('registry-a','new-source',3);assert.throws(()=>S.proposal({history:x.s1.t,snapshot:x.snapshot([replacement,x.x.b],'replacement')}),/record prefix changed/);});
test('v7.206 previously used checkpoint challenge cannot become source challenge',()=>{const x=chain(),b=x.x.registry('registry-b','cp-one',1);assert.throws(()=>S.proposal({history:x.s1.t,snapshot:x.snapshot([x.x.a,b],'later')}),/historical checkpoint/);});
test('v7.206 source floor regression refused even with valid checkpoint signatures',()=>{const x=chain(),a={...x.x.a,pins:{...x.x.a.pins,floor_position:0,floor_sha256:x.x.a.pins.genesis_sha256}};assert.throws(()=>S.proposal({history:x.s1.t,snapshot:x.snapshot([a,x.x.b],'floor')}),/floor rollback/);});
test('v7.206 two additional succession signatures and separate domain mandatory',()=>{const x=chain(),r=x.s1.r;assert.throws(()=>S.verifyHistory({...x.s1.t,records:[{...r,signatures:r.signatures.slice(0,1)}]}),/Two succession/);assert.throws(()=>S.verifyHistory({...x.s1.t,records:[{...r,signatures:x.a.receipt.signatures}]}),/signature rejected/);});
test('v7.206 exact prior digest and independent floor required',()=>{const x=chain();assert.throws(()=>S.verifyHistory({...x.s2.t,records:[x.s1.r,{...x.s2.r,payload:{...x.s2.r.payload,previous_sha256:'0'.repeat(64)}}]}),/payload mismatch/);assert.throws(()=>S.verifyHistory({...x.s2.t,pins:{...x.s2.t.pins,floor_sha256:'0'.repeat(64)}}),/Floor mismatch/);});
test('v7.206 external succession observations cannot conflict',()=>{const x=chain();assert.equal(S.verifyHistory({...x.s2.t,external_observations:[{position:1,record_sha256:S.recordDigest(x.s1.r)}]}).position,2);assert.throws(()=>S.verifyHistory({...x.s2.t,external_observations:[{position:1,record_sha256:S.recordDigest(x.s2.r)}]}),/Conflicting succession/);});
test('v7.206 local immutable append and recovery preserve exact prior bytes',()=>disk(d=>{const x=chain();S.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});const f=path.join(d,'federation-checkpoint-0001.json'),old=fs.readFileSync(f);S.append({directory:d,record:x.s2.r,trust:x.s2.t,previous_trust:x.s1.t});assert.deepEqual(fs.readFileSync(f),old);assert.equal(S.recover({directory:d,trust:x.s2.t}).position,2);}));
test('v7.206 failed append preserves lock and last valid checkpoint',()=>disk(d=>{const x=chain();S.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});assert.throws(()=>S.append({directory:d,record:x.s2.r,trust:x.s2.t}),/previous anchors/);assert.equal(S.recover({directory:d,trust:x.s1.t}).writer_lock_present,true);}));
