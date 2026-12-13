'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const R=require('./github-resource-recovery-v7216.cjs'),P=require('./github-cgroup-profile-v7215.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),group='palaco-v7215-'+'a'.repeat(32),unknown='palaco-v7215-'+'b'.repeat(32);
function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
function fixture(){
 const keys=[key('recovery-a'),key('recovery-b')],policy={journal_id:'recovery-demo',boot_id:'11111111-2222-3333-4444-555555555555',delegated_parent:'/sys/fs/cgroup/palaco-demo',parent_identity:{dev:'1',ino:'2'},runtime_policy_sha256:P.runtimePolicyDigest(),witnesses:keys.map(k=>k.member)};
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
const D=require('./github-custody-continuity-v7219.cjs');
function chain(){
 const x=custody();
 function snapshot(history,inventory,tag){
  const input=x.context(history,inventory,{challenge:sha(tag)}),payload=C.payloadFor(input),receipt={payload,signatures:x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,C.messageFor(k.member,payload),k.privateKey).toString('base64url')}))};
  return {...input,receipt,external_receipt_sha256:C.receiptDigest(receipt),external_observations:[]};
 }
 const base=snapshot(x.x.s1.t,{...x.inventory,creation_receipts:[],lifecycle_lock_present:true},'base-custody'),a=snapshot(x.x.s2.t,{...x.inventory,groups:[{...x.inventory.groups[0],group_identity:{dev:'1',ino:'10'}}]},'first-custody'),b=snapshot(x.x.s2.t,x.inventory,'second-custody');
 const external_base_receipt_sha256=base.external_receipt_sha256,g=D.genesisFor(base,external_base_receipt_sha256),t0={base,external_base_receipt_sha256,records:[],snapshots:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,s){const payload=D.proposal({history:t,snapshot:s}),signatures=x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,D.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,signatures},head=D.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,snapshots:[...t.snapshots,s],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const s1=next(t0,a),s2=next(s1.t,b);return {x,base,a,b,t0,s1,s2,snapshot,next};
}
test('v7.219 historical conflicts remain committed after clean observation',()=>{const x=chain(),a=D.verifyHistory(x.s1.t),b=D.verifyHistory(x.s2.t);assert.equal(b.position,2);assert.equal(b.historical_conflict_count,3);assert.equal(b.historical_conflict_count,a.historical_conflict_count);assert.equal(b.historical_conflicts_sha256,a.historical_conflicts_sha256);assert.equal(b.cleanup_authorized,false);assert.equal(b.live_kernel_inventory_verified,false);});
test('v7.219 independent base receipt mandatory',()=>{const x=chain();assert.throws(()=>D.verifyHistory({...x.t0,external_base_receipt_sha256:'0'.repeat(64)}),/base receipt mismatch/);});
test('v7.219 old custody challenge and no-op observations rejected',()=>{const x=chain();assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.a}),/challenge replay/);assert.throws(()=>D.proposal({history:x.s2.t,snapshot:x.snapshot(x.b.history,x.b.inventory,'new-noop')}),/No new custody/);});
test('v7.219 journal rollback rejected despite valid custody signatures',()=>{const x=chain();assert.throws(()=>D.proposal({history:x.s2.t,snapshot:x.snapshot(x.base.history,x.base.inventory,'rollback')}),/Journal rollback/);});
test('v7.219 journal floor rollback rejected',()=>{const x=chain(),h=x.b.history;assert.throws(()=>D.proposal({history:x.s1.t,snapshot:x.snapshot({...h,pins:{...h.pins,floor_position:0,floor_sha256:h.pins.genesis_sha256}},x.b.inventory,'floor')}),/Journal floor rollback/);});
test('v7.219 later journal cannot reuse historical custody challenge',()=>{const x=chain(),n=x.x.x.next(x.b.history,{kind:'INTENT',group_name:unknown,challenge:x.base.trust.challenge});assert.throws(()=>D.proposal({history:x.s2.t,snapshot:x.snapshot(n.t,x.b.inventory,'later-journal')}),/overlaps historical custody/);});
test('v7.219 conflict digest and two extra domain-separated signatures required',()=>{const x=chain(),r=x.s1.r;assert.throws(()=>D.verifyHistory({...x.s1.t,records:[{...r,payload:{...r.payload,historical_conflict_count:0}}]}),/payload mismatch/);assert.throws(()=>D.verifyHistory({...x.s1.t,records:[{...r,signatures:r.signatures.slice(0,1)}]}),/Two continuity/);assert.throws(()=>D.verifyHistory({...x.s1.t,records:[{...r,signatures:x.a.receipt.signatures}]}),/signature rejected/);});
test('v7.219 floor and external split view rejected',()=>{const x=chain();assert.throws(()=>D.verifyHistory({...x.s2.t,pins:{...x.s2.t.pins,floor_sha256:'0'.repeat(64)}}),/Floor mismatch/);assert.throws(()=>D.verifyHistory({...x.s2.t,external_observations:[{position:1,record_sha256:D.recordDigest(x.s2.r)}]}),/Conflicting continuity/);});
test('v7.219 durable local append and read-only recovery',()=>disk(d=>{const x=chain();D.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});const old=fs.readFileSync(path.join(d,'custody-continuity-0001.json'));D.append({directory:d,record:x.s2.r,trust:x.s2.t,previous_trust:x.s1.t});assert.deepEqual(fs.readFileSync(path.join(d,'custody-continuity-0001.json')),old);assert.equal(D.recover({directory:d,trust:x.s2.t}).historical_conflict_count,3);}));
test('v7.219 failure lock retained and never cleared during recovery',()=>disk(d=>{const x=chain();D.append({directory:d,record:x.s1.r,trust:x.s1.t,previous_trust:x.t0});assert.throws(()=>D.append({directory:d,record:x.s2.r,trust:x.s2.t}),/previous anchors/);const r=D.recover({directory:d,trust:x.s1.t});assert.equal(r.writer_lock_present,true);assert.equal(r.lock_clearance_approved,false);}));
