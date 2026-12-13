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
const L=require('./github-resource-lifecycle-v7217.cjs'),C=require('./github-resource-custody-v7218.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
function custody(){
 const x=fixture(),keys=[key('custody-a'),key('custody-b')],witnesses=keys.map(k=>k.member),receipt=L.creationReceipt(x.t0.policy,x.s1.r,x.binding.group_identity),p=x.t0.policy;
 const inventory={boot_id:p.boot_id,delegated_parent:p.delegated_parent,parent_identity:p.parent_identity,lifecycle_lock_present:false,journal_lock_present:false,
 groups:[{group_name:group,group_identity:x.binding.group_identity,populated:false}],creation_receipts:[{group_name:group,receipt,receipt_sha256:L.receiptDigest(receipt)}]};
 function context(history=x.s2.t,inv=inventory,extra={}){return {history,inventory:inv,witnesses,trust:{journal_head_sha256:history.pins.head_sha256,inventory_sha256:C.inventoryDigest(inv),witness_roster_sha256:governanceDigest(witnesses),challenge:sha('custody-challenge'),excluded_roles:[],...extra}};}
 const input=context(),payload=C.payloadFor(input),r={payload,signatures:keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,C.messageFor(k.member,payload),k.privateKey).toString('base64url')}))};
 return {x,keys,inventory,context,input,receipt:r,verified:{...input,receipt:r,external_receipt_sha256:C.receiptDigest(r),external_observations:[]}};
}
const digestEntries=entries=>crypto.createHash('sha256').update('PALACO-CITADEL-RESOURCE-CUSTODY-V7218\0entries\0'+JSON.stringify(entries)).digest('hex');
function status(x,history,inventory,expected){const p=C.payloadFor(x.context(history,inventory));assert.equal(p.entries_sha256,digestEntries([{group_name:group,status:expected,creation_receipt_sha256:inventory.creation_receipts[0]?.receipt_sha256??null,cleanup_authorized:false,worker_execution_authorized:false}]));}
const O=require('./github-kernel-observation-v7220.cjs');
function observation(){
 const x=custody(),history=x.x.s2.t,challenge=sha('observation-challenge'),o={schema:'palaco.citadel.kernel-observation/1',method:'READ_ONLY_DOUBLE_SAMPLE',journal_head_sha256:history.pins.head_sha256,challenge,elapsed_ms:42,inventory:x.inventory};
 const trust={journal_head_sha256:history.pins.head_sha256,challenge,witness_roster_sha256:governanceDigest(x.keys.map(k=>k.member)),excluded_roles:[],observation_sha256:O.observationDigest(o)},input={history,observation:o,witnesses:x.keys.map(k=>k.member),trust},payload=O.payloadFor(input);
 const receipt={payload,signatures:x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,O.messageFor(k.member,payload),k.privateKey).toString('base64url')}))};
 return {x,input,receipt,verified:{...input,receipt,external_receipt_sha256:O.receiptDigest(receipt),external_observations:[]}};
}
function changed(x,o){return {...x.input,observation:o,trust:{...x.input.trust,observation_sha256:O.observationDigest(o)}};}
test('v7.220 signed observation binds inventory without claiming live origin',()=>{const x=observation(),r=O.verifyObservation(x.verified);assert.equal(r.observation_signatures_verified,2);assert.equal(r.journal_binding_verified,true);assert.equal(r.live_kernel_origin_verified,false);assert.equal(r.atomic_inventory_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.220 observation window and method checked',()=>{const x=observation();for(const n of [-1,1.5,O.MAX_WINDOW_MS+1])assert.throws(()=>O.payloadFor(changed(x,{...x.input.observation,elapsed_ms:n})),/window exceeded/);assert.throws(()=>O.payloadFor(changed(x,{...x.input.observation,method:'OTHER'})),/method mismatch/);});
test('v7.220 independent observation digest detects changed population or locks',()=>{const x=observation(),o=x.input.observation;for(const inventory of [{...o.inventory,lifecycle_lock_present:true},{...o.inventory,groups:[{...o.inventory.groups[0],populated:true}]}])assert.throws(()=>O.payloadFor({...x.input,observation:{...o,inventory}}),/Independent observation mismatch/);});
test('v7.220 challenge and journal head cannot be substituted',()=>{const x=observation();for(const k of ['challenge','journal_head_sha256'])assert.throws(()=>O.payloadFor(changed(x,{...x.input.observation,[k]:'0'.repeat(64)})),/Observation .* mismatch/);});
test('v7.220 historical role separation and challenge replay inherited',()=>{const x=observation(),witnesses=[x.x.x.t0.policy.witnesses[0],x.x.keys[1].member].sort((a,b)=>a.id<b.id?-1:1);assert.throws(()=>O.payloadFor({...x.input,witnesses,trust:{...x.input.trust,witness_roster_sha256:governanceDigest(witnesses)}}),/overlaps journal role/);const challenge=x.x.x.intent.challenge,o={...x.input.observation,challenge};assert.throws(()=>O.payloadFor({...changed(x,o),trust:{...changed(x,o).trust,challenge}}),/challenge overlaps journal/);});
test('v7.220 receipt role domain, dual signatures and independent anchor',()=>{const x=observation();assert.throws(()=>O.verifyObservation({...x.verified,receipt:{...x.receipt,signatures:x.receipt.signatures.slice(0,1)}}),/Two observation/);assert.throws(()=>O.verifyObservation({...x.verified,receipt:{...x.receipt,signatures:x.x.receipt.signatures}}),/signature rejected/);assert.throws(()=>O.verifyObservation({...x.verified,external_receipt_sha256:'0'.repeat(64)}),/receipt mismatch/);});
test('v7.220 conflicting external receipt cannot replace observation',()=>{const x=observation();assert.throws(()=>O.verifyObservation({...x.verified,external_observations:[{...x.receipt,payload:{...x.receipt.payload,elapsed_ms:1}}]}),/Conflicting observation/);});
test('v7.220 missing delegated parent fails read-only',()=>disk(d=>{const x=fixture();assert.throws(()=>O.acquire({directory:d,history:x.t0,challenge:sha('new')}),/ENOENT|delegated|controller|identity/i);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.220 acquisition rejects reused journal challenge without writes',()=>disk(d=>{const x=fixture();assert.throws(()=>O.acquire({directory:d,history:x.s1.t,challenge:x.intent.challenge}),/overlaps journal/);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.220 actual read-only acquisition on delegated empty subtree',{skip:!process.env.PALACO_DELEGATED_CGROUP?'No explicitly delegated writable cgroup supplied':false},()=>disk(d=>{
 const p=process.env.PALACO_DELEGATED_CGROUP,s=fs.lstatSync(p,{bigint:true}),x=fixture({boot_id:fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim(),delegated_parent:p,parent_identity:{dev:String(s.dev),ino:String(s.ino)}});
 const before=fs.readdirSync(d),o=O.acquire({directory:d,history:x.t0,challenge:sha('live-observation')});assert.equal(o.method,'READ_ONLY_DOUBLE_SAMPLE');assert.equal(o.journal_head_sha256,x.t0.pins.head_sha256);assert.ok(o.elapsed_ms<=O.MAX_WINDOW_MS);assert.deepEqual(fs.readdirSync(d),before);
}));
