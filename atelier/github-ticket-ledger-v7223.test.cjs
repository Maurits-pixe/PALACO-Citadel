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
test('v7.223 actual issued and consumed stages match independent checkpoint',()=>disk(d=>{const x=consumed(d),r=D.audit({directory:d,history:x.b.t});assert.equal(r.consumed_count,1);assert.equal(r.signatures_verified,4);assert.equal(r.local_checkpoint_match_verified,true);assert.equal(r.capture_gate_integrated,false);}));
test('v7.223 deleted claim detected by external checkpoint',()=>disk(d=>{const x=consumed(d);fs.unlinkSync(path.join(d,'prospective-'+x.x.input.trust.challenge+'.claimed.json'));assert.throws(()=>D.audit({directory:d,history:x.b.t}),/differs from external checkpoint/);assert.throws(()=>D.proposal({history:x.b.t,entries:x.l.scan(),challenge:sha('rollback')}),/Historical ticket stage/);}));
test('v7.223 entire historical ticket cannot disappear',()=>disk(d=>{const x=consumed(d);assert.throws(()=>D.proposal({history:x.b.t,entries:[],challenge:sha('delete')}),/Historical ticket missing/);}));
test('v7.223 altered bytes and nonexact encoding rejected',()=>disk(d=>{const x=consumed(d),f=path.join(d,'prospective-'+x.x.input.trust.challenge+'.claimed.json'),r=JSON.parse(fs.readFileSync(f));fs.writeFileSync(f,JSON.stringify({...r,claimed_ms:r.claimed_ms+1}));assert.throws(()=>D.audit({directory:d,history:x.b.t}),/differs from external checkpoint/);fs.appendFileSync(f,'\n');assert.throws(()=>x.l.scan(),/Non-exact ticket/);}));
test('v7.223 no checkpoint replay, no-op or stage gaps',()=>disk(d=>{const x=consumed(d),e=x.l.scan();assert.throws(()=>D.proposal({history:x.b.t,entries:e,challenge:sha('cp-a')}),/challenge replay/);assert.throws(()=>D.proposal({history:x.b.t,entries:e,challenge:sha('noop')}),/No new ticket/);assert.throws(()=>D.proposal({history:x.l.t0,entries:[{...e[0],claimed:null,captured:sha('capture')}],challenge:sha('gap')}),/stage prefix/);}));
test('v7.223 independent floor and head detect truncated chain',()=>disk(d=>{const x=consumed(d);assert.throws(()=>D.verifyHistory({...x.b.t,records:x.a.t.records}),/Invalid floor/);assert.throws(()=>D.verifyHistory({...x.b.t,pins:{...x.b.t.pins,head_sha256:'0'.repeat(64)}}),/Head mismatch/);}));
test('v7.223 witness separation and two signatures required',()=>disk(d=>{const x=consumed(d),p=x.l.t0.policy;assert.throws(()=>D.genesisFor({...p,excluded_roles:[...p.excluded_roles,{id:p.witnesses[0].id,spki_sha256:p.witnesses[0].spki_sha256}]}),/overlaps excluded role/);assert.throws(()=>D.verifyHistory({...x.a.t,records:[{...x.a.r,signatures:x.a.r.signatures.slice(0,1)}]}),/Two checkpoint/);}));
test('v7.223 pending publication and symlink fail closed',()=>disk(d=>{const x=prospective(d),l=ledger(d,x);Q.issue({directory:d,input:x.input});const temp=path.join(d,'.prospective-test.tmp');fs.writeFileSync(temp,'pending');assert.throws(()=>l.scan(),/Pending ticket/);fs.unlinkSync(temp);const p=path.join(d,'prospective-'+x.input.trust.challenge+'.claimed.json');fs.symlinkSync(path.join(d,'prospective-'+x.input.trust.challenge+'.issued.json'),p);assert.throws(()=>l.scan(),/Invalid or oversized/);}));
function closureFixture(d){
 const x=custody(),q=prospective(d,x.x.s2.t),p=q.input.ticket.payload,challenge=p.challenge,history=q.input.history;
 Q.issue({directory:d,input:q.input});
 const claim={schema:'palaco.citadel.prospective-claim/1',ticket_sha256:q.input.external_ticket_sha256,challenge,claimed_ms:p.opened_ms+100};
 const o={schema:'palaco.citadel.kernel-observation/1',method:'READ_ONLY_DOUBLE_SAMPLE',journal_head_sha256:history.pins.head_sha256,challenge,elapsed_ms:42,inventory:x.inventory};
 const trust={journal_head_sha256:history.pins.head_sha256,challenge,witness_roster_sha256:governanceDigest(x.keys.map(k=>k.member)),excluded_roles:[],observation_sha256:O.observationDigest(o)},input={history,observation:o,witnesses:x.keys.map(k=>k.member),trust},payload=O.payloadFor(input);
 const or={payload,signatures:x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,O.messageFor(k.member,payload),k.privateKey).toString('base64url')}))},observation_attestation={...input,receipt:or,external_receipt_sha256:O.receiptDigest(or),external_observations:[]};
 const result={schema:'palaco.citadel.prospective-capture/1',ticket_sha256:q.input.external_ticket_sha256,claim_sha256:sha('PALACO-CITADEL-PROSPECTIVE-TICKET-V7222\0claim\0'+JSON.stringify(claim)),completed_ms:claim.claimed_ms+100,observation:o};
 // Explicit synthetic capture files; not a live acquisition test.
 for(const [kind,v] of [['claimed',claim],['captured',result]])fs.writeFileSync(path.join(d,'prospective-'+challenge+'.'+kind+'.json'),JSON.stringify(v),{flag:'wx',mode:0o600});
 const cp=Q.closurePayload({input:q.input,claim,result,observation_attestation}),receipt={payload:cp,signatures:q.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,Q.messageFor('close',k.member,cp),k.privateKey).toString('base64url')}))};
 return {q,claim,result,observation_attestation,args:{directory:d,input:q.input,observation_attestation,receipt,external_receipt_sha256:Q.closureDigest(receipt)}};
}
test('v7.223 synthetic captured evidence closes through actual v7.222 API once',()=>disk(d=>{const x=closureFixture(d),r=Q.close(x.args);assert.equal(r.status,'CLOSED_REVIEW_ONLY');assert.equal(Q.inspect({directory:d,input:x.q.input}).status,'CLOSED_PRESENT_UNVERIFIED');assert.throws(()=>Q.close(x.args),/EEXIST/);const l=ledger(d,x.q),c=l.next(l.t0,l.scan(),'closed-cp');assert.equal(D.audit({directory:d,history:c.t}).closed_count,1);}));
test('v7.223 closure refuses substituted capture, signature or external pin',()=>disk(d=>{const x=closureFixture(d);assert.throws(()=>Q.close({...x.args,external_receipt_sha256:'0'.repeat(64)}),/Independent closure mismatch/);assert.throws(()=>Q.close({...x.args,receipt:{...x.args.receipt,signatures:x.args.receipt.signatures.slice(0,1)}}),/Two ticket/);const f=path.join(d,'prospective-'+x.q.input.trust.challenge+'.captured.json');fs.writeFileSync(f,JSON.stringify({...x.result,observation:{...x.result.observation,elapsed_ms:43}}));assert.throws(()=>Q.close(x.args),/Captured observation mismatch/);assert.equal(Q.inspect({directory:d,input:x.q.input}).status,'CAPTURE_PRESENT_UNVERIFIED');}));
test('v7.223 checkpoint records cannot claim semantic signature validation',()=>disk(d=>{const x=consumed(d),r=D.audit({directory:d,history:x.b.t});assert.equal(r.ticket_signatures_verified,false);assert.equal(r.closure_semantics_verified,false);assert.equal(r.global_single_use_verified,false);assert.equal(r.authorization,'DENY');}));
