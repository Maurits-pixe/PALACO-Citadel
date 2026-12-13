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
test('v7.221 dual time brackets and observer signature verify without asserting live origin',()=>{const x=temporal(),r=T.verifyTemporal(x.verified);assert.equal(r.time_signatures_verified,4);assert.equal(r.observer_signatures_verified,1);assert.equal(r.trusted_clock_verified,false);assert.equal(r.actual_build_provenance_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.221 independent observer identity and build commitment cannot be substituted',()=>{const x=temporal();assert.throws(()=>T.ticketPayload({...x.base,observer:key('other-observer').member}),/Observer identity mismatch/);assert.throws(()=>T.verifyTemporal({...x.verified,trust:{...x.base.trust,observer_build_sha256:sha('other')}}),/Ticket payload mismatch/);});
test('v7.221 time witness cannot share journal or observer role',()=>{const x=temporal(),time_witnesses=[x.k.member,x.keys[1].member];assert.throws(()=>T.ticketPayload({...x.base,time_witnesses,trust:{...x.base.trust,time_roster_sha256:governanceDigest(time_witnesses)}}),/Temporal role overlap/);});
test('v7.221 excluded role cannot attest time',()=>{const x=temporal(),w=x.keys[0].member;assert.throws(()=>T.ticketPayload({...x.base,trust:{...x.base.trust,excluded_roles:[{id:w.id,spki_sha256:w.spki_sha256}]}}),/excluded role overlap/);});
test('v7.221 stale and future observations fail even with signed ticket',()=>{const x=temporal();for(const reference_time_ms of [180050,250101])assert.throws(()=>T.closingPayload({...x.verified,trust:{...x.base.trust,reference_time_ms}}),/Stale or future/);});
test('v7.221 duration and maximum bracket independently enforced',()=>{const x=temporal();assert.throws(()=>T.closingPayload({...x.verified,closed_ms:180001}),/duration exceeds bracket/);assert.throws(()=>T.closingPayload({...x.verified,closed_ms:220000}),/bracket exceeded/);});
test('v7.221 historical challenge reuse rejected even when history digest refreshed',()=>{const x=temporal(),prior=[{challenge:x.base.trust.challenge,receipt_sha256:sha('old'),closed_ms:170000}];assert.throws(()=>T.ticketPayload({...x.base,prior,trust:{...x.base.trust,prior_sha256:T.historyDigest(prior)}}),/Historical challenge replay/);});
test('v7.221 independent prior history and historical time floor checked',()=>{const x=temporal(),prior=[{challenge:sha('prior'),receipt_sha256:sha('old'),closed_ms:190000}];assert.throws(()=>T.ticketPayload({...x.base,prior}),/Independent history mismatch/);assert.throws(()=>x.issue({...x.base,prior,trust:{...x.base.trust,prior_sha256:T.historyDigest(prior)}}),/Historical time rollback/);});
test('v7.221 ticket and time closure require two domain-specific signatures',()=>{const x=temporal();assert.throws(()=>T.verifyTemporal({...x.verified,ticket:{...x.verified.ticket,signatures:x.verified.ticket.signatures.slice(0,1)}}),/Two signatures/);assert.throws(()=>T.verifyTemporal({...x.verified,receipt:{...x.verified.receipt,signatures:x.verified.ticket.signatures}}),/Temporal signature rejected/);});
test('v7.221 observer declaration and independent final receipt pin required',()=>{const x=temporal();assert.throws(()=>T.verifyTemporal({...x.verified,declaration:{...x.verified.declaration,signature:{...x.verified.declaration.signature,signature:'A'.repeat(86)}}}),/Temporal signature rejected/);assert.throws(()=>T.verifyTemporal({...x.verified,external_receipt_sha256:'0'.repeat(64)}),/receipt mismatch/);});
test('v7.221 ticket cannot precede supplied minimum time or follow reference',()=>{const x=temporal();for(const opened_ms of [99999,200001])assert.throws(()=>T.ticketPayload({...x.base,opened_ms}),/Ticket outside reference bounds/);});
