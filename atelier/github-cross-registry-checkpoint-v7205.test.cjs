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
test('v7.205 independently signed checkpoint covers two complete pinned registries',()=>{const x=fixture(),r=C.verifyCheckpoint(x.verified);assert.equal(r.registry_count,2);assert.equal(r.record_count,2);assert.equal(r.checkpoint_signatures_verified,2);assert.equal(r.source_signatures_verified,4);assert.equal(r.global_registry_completeness_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.205 same challenge across distinct jobs rejected',()=>{const x=fixture(),b=x.registry('registry-b','challenge-a',1);assert.throws(()=>C.payloadFor(x.context([x.a,b])),/Cross-registry challenge replay/);});
test('v7.205 same CI job across distinct challenges rejected',()=>{const x=fixture(),b=x.registry('registry-b','challenge-b',0);assert.throws(()=>C.payloadFor(x.context([x.a,b])),/Cross-registry CI job conflict/);});
test('v7.205 catalog omission substitution and reorder fail closed',()=>{const x=fixture();assert.throws(()=>C.payloadFor({...x.input,histories:[x.a]}),/coverage mismatch/);assert.throws(()=>C.payloadFor({...x.input,histories:[x.b,x.a]}),/policy mismatch/);assert.throws(()=>x.context([x.a,x.a]),/order or duplicate/);});
test('v7.205 independent catalog digest and historical head/floor required',()=>{const x=fixture();assert.throws(()=>C.payloadFor({...x.input,trust:{...x.input.trust,catalog_sha256:'0'.repeat(64)}}),/catalog digest mismatch/);assert.throws(()=>C.payloadFor({...x.input,histories:[{...x.a,pins:{...x.a.pins,head_sha256:'0'.repeat(64)}},x.b]}),/catalog pin mismatch/);});
test('v7.205 source witness cannot be checkpoint witness even for empty registry',()=>{const x=fixture(),ctx=x.context([x.registry('registry-a','unused',0,true)]),checkpoint_witnesses=[x.cp[0].member,x.source[0].member];assert.throws(()=>C.payloadFor({...ctx,checkpoint_witnesses,trust:{...ctx.trust,checkpoint_roster_sha256:governanceDigest(checkpoint_witnesses)}}),/overlaps/);});
test('v7.205 checkpoint witness excluded historical identity and SPKI blocked',()=>{const x=fixture(),w=x.cp[0].member;for(const m of [{id:w.id,spki_sha256:sha('other')},{id:'other-role',spki_sha256:w.spki_sha256}])assert.throws(()=>C.payloadFor({...x.input,trust:{...x.input.trust,excluded_roles:[m]}}),/overlaps/);});
test('v7.205 checkpoint challenge cannot overlap source challenge',()=>{const x=fixture();assert.throws(()=>C.payloadFor({...x.input,trust:{...x.input.trust,challenge:x.a.records[0].challenge}}),/overlaps registry challenge/);});
test('v7.205 both checkpoint signatures and witness-specific domain required',()=>{const x=fixture(),r=x.receipt;assert.throws(()=>C.verifyCheckpoint({...x.verified,receipt:{...r,signatures:[r.signatures[0]]}}),/Two checkpoint/);assert.throws(()=>C.verifyCheckpoint({...x.verified,receipt:{...r,signatures:[...r.signatures].reverse()}}),/Wrong checkpoint signer/);const s={...r.signatures[0],signature:crypto.sign(null,C.messageFor(x.cp[1].member,r.payload),x.cp[0].privateKey).toString('base64url')};assert.throws(()=>C.verifyCheckpoint({...x.verified,receipt:{...r,signatures:[s,r.signatures[1]]}}),/signature rejected/);});
test('v7.205 signed register position index and receipt digest cannot change',()=>{const x=fixture(),p=x.receipt.payload;assert.throws(()=>C.verifyCheckpoint({...x.verified,receipt:{...x.receipt,payload:{...p,index_sha256:'0'.repeat(64)}}}),/payload mismatch/);assert.throws(()=>C.verifyCheckpoint({...x.verified,receipt:{...x.receipt,payload:{...p,registers:[{...p.registers[0],position:0},p.registers[1]]}}}),/payload mismatch/);assert.throws(()=>C.verifyCheckpoint({...x.verified,external_receipt_sha256:'0'.repeat(64)}),/receipt mismatch/);});
test('v7.205 historical source replay and exact external observations required',()=>{const x=fixture();assert.equal(C.verifyCheckpoint({...x.verified,external_observations:[x.receipt]}).record_count,2);assert.throws(()=>C.verifyCheckpoint({...x.verified,external_observations:[{...x.receipt,payload:{...x.receipt.payload,record_count:0}}]}),/Conflicting checkpoint/);assert.throws(()=>C.payloadFor({...x.input,histories:[{...x.a,records:[{...x.a.records[0],bundle:'ZmFrZQ'}]},x.b]}),/bundle digest mismatch/);});
test('v7.205 empty catalog and catalog budget rejected; valid empty register covered',()=>{const x=fixture();assert.throws(()=>C.catalogDigest([]),/catalog budget/);assert.throws(()=>C.catalogDigest(Array(9).fill(x.input.trust.catalog[0])),/catalog budget/);assert.equal(C.payloadFor(x.context([x.registry('registry-a','unused',0,true)])).record_count,0);});
