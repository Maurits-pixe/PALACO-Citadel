'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const R=require('./github-resource-recovery-v7216.cjs'),P=require('./github-cgroup-profile-v7215.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),group='palaco-v7215-'+'a'.repeat(32),unknown='palaco-v7215-'+'b'.repeat(32);
function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
function fixture(overrides={}){
 const keys=[key('recovery-a'),key('recovery-b')],policy={journal_id:'recovery-demo',boot_id:'11111111-2222-3333-4444-555555555555',delegated_parent:'/sys/fs/cgroup/palaco-demo',parent_identity:{dev:'1',ino:'2'},runtime_policy_sha256:P.runtimePolicyDigest(),witnesses:keys.map(k=>k.member),...overrides};
 const g=R.genesisFor(policy),t0={policy,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,event){const payload=R.proposal({history:t,event}),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,R.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,signatures},head=R.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const intent={kind:'INTENT',group_name:group,challenge:sha('intent')},binding={kind:'BIND',group_name:group,challenge:sha('binding'),group_identity:{dev:'1',ino:'9'}},s1=next(t0,intent),s2=next(s1.t,binding);
 return {t0,s1,s2,intent,binding,next};
}
function disk(fn){const d=fs.mkdtempSync(path.join(os.tmpdir(),'palaco-v7216-'));try{fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
const L=require('./github-resource-lifecycle-v7217.cjs');
function receipt(x){return L.creationReceipt(x.t0.policy,x.s1.r,x.binding.group_identity);}
function bindingInput(x){const r=receipt(x);return {previous_trust:x.s1.t,trust:x.s2.t,record:x.s2.r,receipt:r,external_receipt_sha256:L.receiptDigest(r)};}
test('v7.217 exact prior intent and independently pinned receipt bind group',()=>{const x=fixture(),r=L.verifyBinding(bindingInput(x));assert.equal(r.group_name,group);assert.equal(r.authorization,'DENY');assert.equal(r.worker_execution_authorized,false);});
test('v7.217 creation receipt cannot rebind device or inode',()=>{const x=fixture(),i=bindingInput(x),r={...i.receipt,group_identity:{dev:'1',ino:'10'}};assert.throws(()=>L.verifyBinding({...i,receipt:r,external_receipt_sha256:L.receiptDigest(r)}),/receipt binding mismatch/);});
test('v7.217 creation receipt cannot replace boot, parent or intent',()=>{const x=fixture(),i=bindingInput(x);for(const r of [{...i.receipt,boot_id:'other'},{...i.receipt,parent_identity:{dev:'1',ino:'3'}},{...i.receipt,intent_sha256:'0'.repeat(64)}])assert.throws(()=>L.verifyBinding({...i,receipt:r,external_receipt_sha256:L.receiptDigest(r)}),/receipt binding mismatch/);});
test('v7.217 independent creation receipt pin mandatory',()=>{const x=fixture();assert.throws(()=>L.verifyBinding({...bindingInput(x),external_receipt_sha256:'0'.repeat(64)}),/receipt mismatch/);});
test('v7.217 exact single signed transition required',()=>{const x=fixture();assert.throws(()=>L.verifyBinding({...bindingInput(x),previous_trust:x.t0}),/Exact single transition/);assert.throws(()=>L.verifyBinding({...bindingInput(x),record:x.s1.r}),/Exact single transition/);});
test('v7.217 no creation before valid signed intent',()=>disk(d=>{const x=fixture();assert.throws(()=>L.createWithIntent({directory:d,previous_trust:x.t0,trust:x.s2.t,record:x.s2.r}),/Exact single transition/);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.217 missing delegated parent fails without journal or group creation',()=>disk(d=>{const x=fixture();assert.throws(()=>L.createWithIntent({directory:d,previous_trust:x.t0,trust:x.s1.t,record:x.s1.r}),/ENOENT|delegated|controller|identity/i);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.217 missing delegated parent cannot bind a synthetic receipt',()=>disk(d=>{const x=fixture();assert.throws(()=>L.bindCreated({...bindingInput(x),directory:d}),/ENOENT|delegated|controller|identity/i);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.217 actual intent-before-create and binding on delegated cgroup',{skip:!process.env.PALACO_DELEGATED_CGROUP?'No explicitly delegated writable cgroup supplied':false},()=>disk(d=>{
 const p=process.env.PALACO_DELEGATED_CGROUP,s=fs.lstatSync(p,{bigint:true}),x=fixture({boot_id:fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim(),delegated_parent:p,parent_identity:{dev:String(s.dev),ino:String(s.ino)}});
 const name='palaco-v7215-'+crypto.randomBytes(16).toString('hex'),intent=x.next(x.t0,{kind:'INTENT',group_name:name,challenge:sha(name+'intent')});
 const r=L.createWithIntent({directory:d,previous_trust:x.t0,trust:intent.t,record:intent.r});
 try{
  assert.equal(r.intent_published_before_mkdir,true);assert.equal(R.recover({directory:d,trust:intent.t}).position,1);
  const bind=x.next(intent.t,{kind:'BIND',group_name:name,challenge:sha(name+'bind'),group_identity:r.receipt.group_identity});
  const result=L.bindCreated({directory:d,previous_trust:intent.t,trust:bind.t,record:bind.r,external_receipt_sha256:r.receipt_sha256});
  assert.equal(result.status,'BOUND_REVIEW_ONLY');assert.equal(result.worker_execution_authorized,false);assert.equal(L.inspect({directory:d,trust:bind.t}).entries.find(e=>e.group_name===name).status,'BOUND_EMPTY');
 }finally{fs.rmdirSync(path.join(p,name));}
}));
