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
const J=require('./github-consumption-publication-v7226.cjs');
function publication(d,e){
 const x=final(d),keys=[key('publication-a'),key('publication-b')],policy={ticket_store_sha256:Q.storeDigest(d),publication_store_sha256:Q.storeDigest(e),ledger_genesis_sha256:x.a.t.pins.genesis_sha256,witnesses:keys.map(k=>k.member)},g=J.genesisFor(policy),t0={policy,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 const source={input:x.x.input,history:x.a.t,successor:x.b.t,claim:x.c.claim,start:null};
 function next(t,s,tag){const payload=J.proposal({history:t,source:s,challenge:sha(tag)}),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,J.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,source:s,signatures},head=J.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const a=next(t0,source,'publication-consumed');
 function started(){assert.throws(()=>F.capture(x.finalArgs),/ENOENT|delegated|controller|identity/i);const file=path.join(d,'ticket-finality-'+source.input.trust.challenge+'.started.json'),start=JSON.parse(fs.readFileSync(file,'utf8'));return {file,s:{...source,start}};}
 return {x,keys,policy,t0,source,a,next,started};
}
test('v7.226 full consumption checkpoint replay and distinct publication signatures',()=>disk(d=>disk(e=>{const x=publication(d,e),r=J.verifyHistory(x.a.t);assert.equal(r.consumed_count,1);assert.equal(r.started_count,0);assert.equal(r.publication_signatures_verified,2);assert.equal(r.global_single_use_verified,false);assert.equal(J.auditLocal({directory:d,history:x.a.t}).published_local_prefix_verified,true);})));
test('v7.226 actual failed invocation start marker binds irreversible publication history',()=>disk(d=>disk(e=>{const x=publication(d,e),s=x.started(),b=x.next(x.a.t,s.s,'publication-started');assert.equal(J.verifyHistory(b.t).started_count,1);assert.equal(J.auditLocal({directory:d,history:b.t}).published_local_prefix_verified,true);fs.unlinkSync(s.file);assert.throws(()=>J.auditLocal({directory:d,history:b.t}),/Invalid or oversized/);})));
test('v7.226 published claim removal or byte substitution detected',()=>disk(d=>disk(e=>{const x=publication(d,e),f=path.join(d,'prospective-'+x.source.input.trust.challenge+'.claimed.json');fs.unlinkSync(f);assert.throws(()=>J.auditLocal({directory:d,history:x.a.t}),/Invalid or oversized/);fs.writeFileSync(f,JSON.stringify({...x.source.claim,claimed_ms:x.source.claim.claimed_ms+1}));assert.throws(()=>J.auditLocal({directory:d,history:x.a.t}),/Published claim changed/);})));
test('v7.226 publication start cannot precede consumption or alter source history',()=>disk(d=>disk(e=>{const x=publication(d,e),s=x.started();assert.throws(()=>J.proposal({history:x.t0,source:s.s,challenge:sha('early')}),/Unstarted consumption/);assert.throws(()=>J.proposal({history:x.a.t,source:{...s.s,start:{...s.s.start,claim_sha256:'0'.repeat(64)}},challenge:sha('bad')}),/Start claim mismatch/);const b=x.next(x.a.t,s.s,'start');assert.throws(()=>J.proposal({history:b.t,source:s.s,challenge:sha('again')}),/Unstarted consumption/);})));
test('v7.226 duplicate consumption and publication nonce rejected',()=>disk(d=>disk(e=>{const x=publication(d,e);assert.throws(()=>J.proposal({history:x.a.t,source:x.source,challenge:sha('again')}),/already published/);assert.throws(()=>J.proposal({history:x.a.t,source:x.source,challenge:sha('publication-consumed')}),/challenge replay/);})));
test('v7.226 publication witnesses separated from checkpoint and ticket roles',()=>disk(d=>disk(e=>{const x=publication(d,e),p={...x.policy,witnesses:[x.source.input.observer,x.keys[1].member]},g=J.genesisFor(p),h={...x.t0,policy:p,pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g}};assert.throws(()=>J.proposal({history:h,source:x.source,challenge:sha('role')}),/Publication witness role overlap/);})));
test('v7.226 independent publication floor and split view refused',()=>disk(d=>disk(e=>{const x=publication(d,e);assert.throws(()=>J.verifyHistory({...x.a.t,pins:{...x.a.t.pins,floor_sha256:'0'.repeat(64)}}),/Publication floor mismatch/);assert.throws(()=>J.verifyHistory({...x.a.t,external_observations:[{position:1,record_sha256:'0'.repeat(64)}]}),/Conflicting publication/);})));
test('v7.226 two publication signatures and exact source required',()=>disk(d=>disk(e=>{const x=publication(d,e),r=x.a.r;assert.throws(()=>J.verifyHistory({...x.a.t,records:[{...r,signatures:r.signatures.slice(0,1)}]}),/Two publication/);assert.throws(()=>J.verifyHistory({...x.a.t,records:[{...r,source:{...r.source,claim:{...r.source.claim,claimed_ms:r.source.claim.claimed_ms+1}}}]}),/Claim checkpoint mismatch/);})));
test('v7.226 durable separate publication store and read-only recovery',()=>disk(d=>disk(e=>{const x=publication(d,e),s=x.started(),b=x.next(x.a.t,s.s,'start');J.append({directory:e,record:x.a.r,trust:x.a.t,previous_trust:x.t0});const old=fs.readFileSync(path.join(e,'consumption-publication-0001.json'));J.append({directory:e,record:b.r,trust:b.t,previous_trust:x.a.t});assert.deepEqual(fs.readFileSync(path.join(e,'consumption-publication-0001.json')),old);assert.equal(J.recover({directory:e,trust:b.t}).started_count,1);assert.throws(()=>J.recover({directory:d,trust:b.t}),/storage identity mismatch/);})));
test('v7.226 failed publication retains lock; deleted external record fails anchored recovery',()=>disk(d=>disk(e=>{const x=publication(d,e);J.append({directory:e,record:x.a.r,trust:x.a.t,previous_trust:x.t0});assert.throws(()=>J.append({directory:e,record:x.a.r,trust:x.a.t}),/previous anchors/);assert.equal(J.recover({directory:e,trust:x.a.t}).writer_lock_present,true);fs.unlinkSync(path.join(e,'consumption-publication-0001.json'));assert.throws(()=>J.recover({directory:e,trust:x.a.t}),/Invalid floor/);})));
