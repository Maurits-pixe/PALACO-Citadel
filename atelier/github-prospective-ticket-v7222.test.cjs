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
 return {base,sign,input:sign(base)};
}
test('v7.222 ticket constructed without any observation',()=>disk(d=>{const x=prospective(d),p=Q.verifyTicket(x.input);assert.equal(p.challenge,x.base.trust.challenge);assert.equal(Q.issue({directory:d,input:x.input}).status,'ISSUED');assert.equal(Q.inspect({directory:d,input:x.input}).status,'ISSUED');}));
test('v7.222 repeated issuance cannot overwrite ticket',()=>disk(d=>{const x=prospective(d);Q.issue({directory:d,input:x.input});assert.throws(()=>Q.issue({directory:d,input:x.input}),/EEXIST/);assert.equal(Q.inspect({directory:d,input:x.input}).status,'ISSUED');}));
test('v7.222 unissued ticket cannot enter capture',()=>disk(d=>{const x=prospective(d);assert.throws(()=>Q.capture({directory:d,journal_directory:d,input:x.input}),/Invalid or oversized/);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.222 failed real acquisition consumes ticket before invoking kernel observer',()=>disk(d=>{const x=prospective(d);Q.issue({directory:d,input:x.input});assert.throws(()=>Q.capture({directory:d,journal_directory:d,input:x.input}),/ENOENT|delegated|controller|identity/i);assert.equal(Q.inspect({directory:d,input:x.input}).status,'CONSUMED_NO_CAPTURE');assert.throws(()=>Q.capture({directory:d,journal_directory:d,input:x.input}),/EEXIST/);assert.throws(()=>Q.issue({directory:d,input:x.input}),/already consumed/);}));
test('v7.222 expired ticket fails before publication',()=>disk(d=>{const x=prospective(d),now=Date.now(),i=x.sign({...x.base,opened_ms:now-2000,expires_ms:now-1000});assert.throws(()=>Q.issue({directory:d,input:i}),/not active/);assert.deepEqual(fs.readdirSync(d),[]);}));
test('v7.222 independent store identity prevents relocation',()=>disk(d=>disk(e=>{const x=prospective(d);assert.throws(()=>Q.issue({directory:e,input:x.input}),/store identity mismatch/);assert.deepEqual(fs.readdirSync(e),[]);})));
test('v7.222 signatures and external ticket anchor mandatory',()=>disk(d=>{const x=prospective(d);assert.throws(()=>Q.verifyTicket({...x.input,ticket:{...x.input.ticket,signatures:x.input.ticket.signatures.slice(0,1)}}),/Two ticket/);assert.throws(()=>Q.verifyTicket({...x.input,external_ticket_sha256:'0'.repeat(64)}),/Independent ticket mismatch/);}));
test('v7.222 time window and historical challenge guards',()=>disk(d=>{const h=fixture().s1.t,x=prospective(d,h);assert.throws(()=>Q.ticketPayload({...x.base,expires_ms:x.base.opened_ms+Q.MAX_WINDOW_MS+1}),/window exceeded/);assert.throws(()=>Q.ticketPayload({...x.base,trust:{...x.base.trust,challenge:h.records[0].payload.event.challenge}}),/overlaps journal/);}));
test('v7.222 observer and time roles cannot overlap',()=>disk(d=>{const x=prospective(d),time_witnesses=[x.base.observer,x.base.time_witnesses[1]];assert.throws(()=>Q.ticketPayload({...x.base,time_witnesses,trust:{...x.base.trust,time_roster_sha256:governanceDigest(time_witnesses)}}),/role overlap/);}));
test('v7.222 actual prospective acquisition on delegated subtree',{skip:!process.env.PALACO_DELEGATED_CGROUP?'No explicitly delegated writable cgroup supplied':false},()=>disk(d=>disk(j=>{
 const p=process.env.PALACO_DELEGATED_CGROUP,s=fs.lstatSync(p,{bigint:true}),h=fixture({boot_id:fs.readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim(),delegated_parent:p,parent_identity:{dev:String(s.dev),ino:String(s.ino)}}).t0,x=prospective(d,h);
 Q.issue({directory:d,input:x.input});const r=Q.capture({directory:d,journal_directory:j,input:x.input});assert.equal(r.status,'CAPTURED_REVIEW_ONLY');assert.equal(Q.inspect({directory:d,input:x.input}).status,'CAPTURE_PRESENT_UNVERIFIED');assert.throws(()=>Q.capture({directory:d,journal_directory:j,input:x.input}),/EEXIST/);
})));
