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
const T=require('./github-temporal-provenance-v7221.cjs');
function temporal(){
 const x=observation(),k=key('observer-one'),keys=[key('time-a'),key('time-b')],observer=k.member,time_witnesses=keys.map(k=>k.member),prior=[];
 const trust={observer_sha256:T.observerDigest(observer),observer_build_sha256:sha('fixture-build'),time_roster_sha256:governanceDigest(time_witnesses),challenge:x.input.trust.challenge,journal_head_sha256:x.input.history.pins.head_sha256,prior_sha256:T.historyDigest(prior),reference_time_ms:200000,minimum_time_ms:100000,excluded_roles:[]};
 const base={observation:x.verified,observer,time_witnesses,trust,prior,opened_ms:180000,closed_ms:180100};
 const sign=(role,k,payload)=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,T.messageFor(role,k.member,payload),k.privateKey).toString('base64url')});
 function issue(b){const tp=T.ticketPayload(b),ticket={payload:tp,signatures:keys.map(k=>sign('ticket',k,tp))},withTicket={...b,ticket},dp=T.observerPayload(withTicket),declaration={payload:dp,signature:sign('observer',k,dp)},withDeclaration={...withTicket,declaration},cp=T.closingPayload(withDeclaration),receipt={payload:cp,signatures:keys.map(k=>sign('time',k,cp))};return {...withDeclaration,receipt,external_receipt_sha256:T.receiptDigest(receipt)};}
 return {x,k,keys,base,issue,verified:issue(base)};
}
const Q=require('./github-prospective-ticket-v7222.cjs');
function prospective(d,history=fixture().t0){
 const observer=key('observer-one').member,keys=[key('time-a'),key('time-b')],time_witnesses=keys.map(k=>k.member),now=Date.now();
 const trust={store_sha256:Q.storeDigest(d),journal_head_sha256:history.pins.head_sha256,observer_sha256:T.observerDigest(observer),observer_build_sha256:sha('fixture-build'),time_roster_sha256:governanceDigest(time_witnesses),challenge:sha('prospective-challenge'),excluded_roles:[]};
 const base={history,observer,time_witnesses,trust,opened_ms:now-1000,expires_ms:now+20000};
 function sign(b){const payload=Q.ticketPayload(b),ticket={payload,signatures:keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,Q.messageFor('issue',k.member,payload),k.privateKey).toString('base64url')}))};return {...b,ticket,external_ticket_sha256:Q.ticketDigest(ticket)};}
 return {base,sign,keys,input:sign(base)};
}
const D=require('./github-ticket-ledger-v7223.cjs');
function ledger(d,x){
 const keys=[key('checkpoint-a'),key('checkpoint-b')],excluded_roles=[...x.input.history.policy.witnesses,x.input.observer,...x.input.time_witnesses].map(w=>({id:w.id,spki_sha256:w.spki_sha256})),policy={store_sha256:Q.storeDigest(d),witnesses:keys.map(k=>k.member),excluded_roles},g=D.genesisFor(policy),t0={policy,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 function next(t,entries,tag){const payload=D.proposal({history:t,entries,challenge:sha(tag)}),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,D.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,signatures},head=D.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const scan=()=>D.scanStore({directory:d,store_sha256:policy.store_sha256});return {t0,next,scan};
}
function consumed(d){const x=prospective(d),l=ledger(d,x);Q.issue({directory:d,input:x.input});const a=l.next(l.t0,l.scan(),'cp-a');assert.throws(()=>Q.capture({directory:d,journal_directory:d,input:x.input}),/ENOENT|delegated|controller|identity/i);const b=l.next(a.t,l.scan(),'cp-b');return {x,l,a,b};}
const A=require('./github-ticket-admission-v7224.cjs');
function ready(d){const x=prospective(d),l=ledger(d,x);Q.issue({directory:d,input:x.input});const a=l.next(l.t0,l.scan(),'cp-a');return {x,l,a,args:{directory:d,journal_directory:d,input:x.input,history:a.t,external_pins:structuredClone(a.t.pins)}};}
const F=require('./github-consumption-finality-v7225.cjs');
function protectedReady(d,history=fixture().t0){
 const x=prospective(d,history),l=ledger(d,x);F.enable({directory:d,history:l.t0,external_pins:l.t0.pins});Q.issue({directory:d,input:x.input});const a=l.next(l.t0,l.scan(),'cp-a');
 const args={directory:d,journal_directory:d,input:x.input,history:a.t,external_pins:a.t.pins};return {x,l,a,args};
}
function final(d,h){
 const x=protectedReady(d,h),c=F.claim(x.args),b=x.l.next(x.a.t,c.post_inventory,'cp-consumed');return {...x,c,b,finalArgs:{...x.args,successor:b.t,external_successor_pins:b.t.pins}};
}
test('v7.225 marked store refuses legacy direct capture without claim',()=>disk(d=>{const x=protectedReady(d);assert.throws(()=>Q.capture(x.args),/Protected store requires/);assert.equal(Q.inspect(x.args).status,'ISSUED');}));
test('v7.225 old cooperative gate cannot bypass protected store',()=>disk(d=>{const x=protectedReady(d);assert.throws(()=>A.capture(x.args),/Protected store requires/);assert.equal(Q.inspect(x.args).status,'ISSUED');assert.equal(fs.existsSync(path.join(d,F.LOCK)),true);}));
test('v7.225 claim persisted before any observer invocation',()=>disk(d=>{const x=protectedReady(d),c=F.claim(x.args);assert.equal(c.observation_invoked,false);assert.equal(c.status,'CONSUMED_PENDING_EXTERNAL_CHECKPOINT');assert.equal(Q.inspect(x.args).status,'CONSUMED_NO_CAPTURE');assert.equal(fs.existsSync(path.join(d,F.LOCK)),false);}));
test('v7.225 exact independent consumed checkpoint verifies',()=>disk(d=>{const x=final(d),r=F.verifyConsumption(x.finalArgs);assert.equal(r.head,x.b.t.pins.head_sha256);assert.equal(r.c.challenge,x.x.input.trust.challenge);}));
test('v7.225 missing successor and changed external pins reject before observer',()=>disk(d=>{const x=final(d);assert.throws(()=>F.verifyConsumption({...x.finalArgs,successor:x.a.t,external_successor_pins:x.a.t.pins}),/Exactly one/);assert.throws(()=>F.verifyConsumption({...x.finalArgs,external_successor_pins:{...x.b.t.pins,head_sha256:'0'.repeat(64)}}),/Independent finality anchors mismatch/);}));
test('v7.225 consumed checkpoint without latest external floor rejected',()=>disk(d=>{const x=final(d),pins={...x.b.t.pins,floor_position:1,floor_sha256:x.a.t.pins.head_sha256};assert.throws(()=>F.verifyConsumption({...x.finalArgs,successor:{...x.b.t,pins},external_successor_pins:pins}),/externally floored/);}));
test('v7.225 removed or changed local claim cannot pass external consumption checkpoint',()=>disk(d=>{const x=final(d),f=path.join(d,'prospective-'+x.x.input.trust.challenge+'.claimed.json');fs.unlinkSync(f);assert.throws(()=>F.verifyConsumption(x.finalArgs),/Invalid or oversized/);fs.writeFileSync(f,JSON.stringify({...x.c.claim,claimed_ms:x.c.claim.claimed_ms+1}));assert.throws(()=>F.verifyConsumption(x.finalArgs),/Unexpected target stage change/);}));
test('v7.225 failed real acquisition retains start marker and quarantine lock',()=>disk(d=>{const x=final(d);assert.throws(()=>F.capture(x.finalArgs),/ENOENT|delegated|controller|identity/i);assert.equal(fs.existsSync(path.join(d,'ticket-finality-'+x.x.input.trust.challenge+'.started.json')),true);assert.equal(fs.existsSync(path.join(d,F.LOCK)),true);assert.throws(()=>F.capture(x.finalArgs),/EEXIST/);}));
test('v7.225 existing start marker forbids second invocation even without writer lock',()=>disk(d=>{const x=final(d),f=path.join(d,'ticket-finality-'+x.x.input.trust.challenge+'.started.json');fs.writeFileSync(f,'prior invocation',{mode:0o600});assert.throws(()=>F.capture(x.finalArgs),/EEXIST/);assert.equal(fs.readFileSync(f,'utf8'),'prior invocation');}));
test('v7.225 actual gated acquisition after external consumption checkpoint',{skip:!process.env.PALACO_DELEGATED_CGROUP?'No explicitly delegated writable cgroup supplied':false},()=>disk(d=>disk(j=>{
 const p=process.env.PALACO_DELEGATED_CGROUP,s=fs.lstatSync(p,{bigint:true}),h=fixture({boot_id:fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim(),delegated_parent:p,parent_identity:{dev:String(s.dev),ino:String(s.ino)}}).t0,x=final(d,h);
 const r=F.capture({...x.finalArgs,journal_directory:j});assert.equal(r.status,'CAPTURED_PENDING_NEXT_CHECKPOINT');assert.equal(r.consumption_checkpoint_verified,true);assert.equal(r.external_capture_published,false);assert.equal(Q.inspect(x.args).status,'CAPTURE_PRESENT_UNVERIFIED');
})));
