'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const R=require('./github-durable-differential-witness-v7204.cjs'),W=require('./github-portable-differential-witness-v7203.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const original=fs.readFileSync(path.join(__dirname,'evidence-v7202','v7201-log-excerpt.json')),originalPins=require('./evidence-v7202/v7201-pins.json');
function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
function fixture(){
 const keys=[key('witness-a'),key('witness-b')],witnesses=keys.map(k=>k.member),policy={registry_id:'demo-registry',witness_roster_sha256:governanceDigest(witnesses),excluded_roles:[]};
 function bundle(tag,jobDelta=0){
  // Nonzero jobDelta creates explicitly synthetic metadata for multi-entry tests only.
  const e=JSON.parse(original);e.job_id+=jobDelta;const excerpt_bytes=Buffer.from(JSON.stringify(e)+'\n');
  const excerpt_pins={...originalPins,job_id:e.job_id,excerpt_sha256:sha(excerpt_bytes)},trust={excerpt_pins,witness_roster_sha256:policy.witness_roster_sha256,challenge:sha(tag),excluded_roles:policy.excluded_roles};
  const payload=W.payloadFor({excerpt_bytes,witnesses,trust}),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,W.messageFor(k.member,payload),k.privateKey).toString('base64url')}));
  const receipt={payload,signatures},bytes=W.encodeBundle({excerpt_bytes,witnesses,receipt,trust}),anchor={trust,bundle_sha256:sha(bytes),receipt_sha256:W.receiptDigest(receipt)};
  return {bytes,anchor};
 }
 const g=R.genesisFor(policy),t0={policy,records:[],anchors:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,b){const r=R.proposal({history:t,bundle_bytes:b.bytes,anchor:b.anchor}),head=R.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,anchors:[...t.anchors,b.anchor],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const b1=bundle('challenge-one'),b2=bundle('challenge-two',1),s1=next(t0,b1),s2=next(s1.t,b2);
 return {policy,bundle,b1,b2,t0,s1,s2};
}
function disk(fn){const d=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-v7204-'));try{fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
test('v7.204 two unique jobs and challenges form pinned chain',()=>{const x=fixture(),r=R.verifyHistory(x.s2.t);assert.equal(r.position,2);assert.equal(r.unique_challenges,2);assert.equal(r.unique_ci_jobs,2);assert.equal(r.global_challenge_freshness_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.204 same challenge with different signed job rejected',()=>{const x=fixture(),b=x.bundle('challenge-one',2);assert.throws(()=>R.proposal({history:x.s1.t,bundle_bytes:b.bytes,anchor:b.anchor}),/Challenge replay/);});
test('v7.204 same job with fresh signed challenge rejected',()=>{const x=fixture(),b=x.bundle('different-challenge');assert.throws(()=>R.proposal({history:x.s1.t,bundle_bytes:b.bytes,anchor:b.anchor}),/duplicate CI job/);});
test('v7.204 historical anchor or previous hash tampering rejected',()=>{const x=fixture();assert.throws(()=>R.verifyHistory({...x.s2.t,records:[x.s1.r,{...x.s2.r,previous_sha256:'0'.repeat(64)}]}),/record mismatch/);assert.throws(()=>R.verifyHistory({...x.s2.t,anchors:[x.b2.anchor,x.b1.anchor]}),/bundle digest mismatch/);});
test('v7.204 independent floor and head prevent rollback',()=>{const x=fixture();assert.throws(()=>R.verifyHistory({...x.s2.t,records:[x.s1.r],anchors:[x.b1.anchor]}),/Invalid floor/);assert.throws(()=>R.verifyHistory({...x.s2.t,pins:{...x.s2.t.pins,floor_sha256:x.s1.t.pins.head_sha256}}),/Floor mismatch/);});
test('v7.204 conflicting external observation rejected',()=>{const x=fixture();assert.equal(R.verifyHistory({...x.s2.t,external_observations:[{position:1,record_sha256:R.recordDigest(x.s1.r)}]}).position,2);assert.throws(()=>R.verifyHistory({...x.s2.t,external_observations:[{position:1,record_sha256:R.recordDigest(x.s2.r)}]}),/Conflicting external observation/);});
test('v7.204 fixed policy cannot change without new genesis',()=>{const x=fixture();assert.throws(()=>R.verifyHistory({...x.s2.t,policy:{...x.policy,registry_id:'other-registry'}}),/Genesis mismatch/);assert.throws(()=>R.verifyHistory({...x.s2.t,anchors:[{...x.b1.anchor,trust:{...x.b1.anchor.trust,witness_roster_sha256:'0'.repeat(64)}},x.b2.anchor]}),/Witness policy changed/);});
test('v7.204 immutable local records and exact recovery',()=>disk(d=>{const x=fixture();R.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});const f=path.join(d,'differential-witness-0001.json'),old=fs.readFileSync(f);R.append({directory:d,record:x.s2.r,trust:x.s2.t,previous_trust:x.s1.t});assert.deepEqual(fs.readFileSync(f),old);assert.equal(R.recover({directory:d,trust:x.s2.t}).position,2);}));
test('v7.204 failed append retains exclusive lock without overwriting predecessor',()=>disk(d=>{const x=fixture();R.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});assert.throws(()=>R.append({directory:d,record:x.s2.r,trust:x.s2.t}),/previous anchors/);assert.equal(R.recover({directory:d,trust:x.s1.t}).writer_lock_present,true);assert.throws(()=>R.append({directory:d,record:x.s2.r,trust:x.s2.t,previous_trust:x.s1.t}),/EEXIST/);}));
test('v7.204 noncanonical local bytes and missing record fail closed',()=>disk(d=>{const x=fixture();R.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});const f=path.join(d,'differential-witness-0001.json');fs.appendFileSync(f,' ');assert.throws(()=>R.recover({directory:d,trust:x.s1.t}),/Non-exact/);fs.unlinkSync(f);assert.throws(()=>R.recover({directory:d,trust:x.s1.t}),/budget|Invalid floor/);}));
test('v7.204 nonprivate directory rejected',()=>disk(d=>{const x=fixture();fs.chmodSync(d,0o755);assert.throws(()=>R.recover({directory:d,trust:x.t0}),/Private directory/);}));
