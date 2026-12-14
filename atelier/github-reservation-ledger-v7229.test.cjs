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
const V=require('./github-publication-continuity-v7227.cjs');
function gated(d,e,history=fixture().t0){
 const x=protectedReady(d,history),keys=[key('publication-a'),key('publication-b')],policy={ticket_store_sha256:Q.storeDigest(d),publication_store_sha256:Q.storeDigest(e),ledger_genesis_sha256:x.a.t.pins.genesis_sha256,witnesses:keys.map(k=>k.member)},g=J.genesisFor(policy),t0={policy,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 V.enable({directory:d,publication_directory:e,history:x.a.t,external_pins:x.a.t.pins,publication:t0,external_publication_pins:t0.pins});
 const c=F.claim(x.args),b=x.l.next(x.a.t,c.post_inventory,'cp-consumed'),source={input:x.x.input,history:x.a.t,successor:b.t,claim:c.claim,start:null};
 function next(t,s,tag){const payload=J.proposal({history:t,source:s,challenge:sha(tag)}),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,J.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,source:s,signatures},head=J.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const a=next(t0,source,'publication-consumed');J.append({directory:e,record:a.r,trust:a.t,previous_trust:t0});
 const args={...x.args,successor:b.t,external_successor_pins:b.t.pins,publication_directory:e,publication:a.t,external_publication_pins:a.t.pins};
 return {x,c,b,source,a,t0,next,args,keys};
}
function second(x,fork=false){
 const q=x.x.x,base={...q.base,trust:{...q.base.trust,challenge:sha('second-ticket')}},input=q.sign(base),challenge=input.trust.challenge;
 const issued={challenge,issued:sha(Buffer.from(JSON.stringify(input.ticket))),claimed:null,captured:null,closed:null};
 const start=fork?x.x.l.t0:x.b.t,entries=fork?[issued]:[...x.b.t.records.at(-1).payload.entries,issued].sort((a,b)=>a.challenge<b.challenge?-1:1);
 const a=x.x.l.next(start,entries,'second-issued'),claim={schema:'palaco.citadel.prospective-claim/1',ticket_sha256:input.external_ticket_sha256,challenge,claimed_ms:input.opened_ms+10};
 const after=entries.map(e=>e.challenge===challenge?{...e,claimed:sha(Buffer.from(JSON.stringify(claim)))}:e),b=x.x.l.next(a.t,after,'second-consumed');
 return {input,history:a.t,successor:b.t,claim,start:null};
}
const S=require('./github-start-reservation-v7228.cjs');
function reserved(d,e,h){
 const x=gated(d,e,h);S.enable(x.args);
 const base={...x.args,reserved_ms:Date.now()-1,expires_ms:x.source.input.expires_ms};
 function sign(b){const payload=S.payloadFor(b),reservation={payload,signatures:x.keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,S.messageFor(k.member,payload),k.privateKey).toString('base64url')}))};return {...b,reservation,external_reservation_sha256:S.receiptDigest(reservation)};}
 // Local clock rounding may equal the claim timestamp.
 base.reserved_ms=Math.max(base.reserved_ms,x.c.claim.claimed_ms);
 const args=sign(base),file=path.join(e,'start-reservation-'+x.source.input.trust.challenge+'.json'),local=path.join(d,'ticket-finality-'+x.source.input.trust.challenge+'.started.json');
 return {x,base,args,sign,file,local};
}
const Z=require('./github-reservation-ledger-v7229.cjs');
function historyFixture(d,e,f){
 const x=reserved(d,e),keys=[key('reservation-ledger-a'),key('reservation-ledger-b')],policy={ticket_store_sha256:Q.storeDigest(d),publication_store_sha256:Q.storeDigest(e),reservation_store_sha256:Q.storeDigest(f),publication_genesis_sha256:x.args.publication.pins.genesis_sha256,witnesses:keys.map(k=>k.member)},g=Z.genesisFor(policy),t0={policy,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_observations:[]};
 const source={publication:x.args.publication,reservation:x.args.reservation,external_reservation_sha256:x.args.external_reservation_sha256};
 function next(t,s,tag){const payload=Z.proposal({history:t,source:s,challenge:sha(tag)}),signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,Z.messageFor(k.member,payload),k.privateKey).toString('base64url')})),r={payload,source:s,signatures},head=Z.recordDigest(r),records=[...t.records,r];return {r,t:{...t,records,pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const a=next(t0,source,'third-ledger'),args={directory:d,publication_directory:e,publication:source.publication,external_publication_pins:source.publication.pins,history:a.t,external_pins:a.t.pins};
 function acquire(){assert.throws(()=>S.capture(x.args),/ENOENT|delegated|controller|identity/i);}
 return {x,keys,policy,t0,source,next,a,args,acquire};
}
function triple(fn){return disk(d=>disk(e=>disk(f=>fn(d,e,f))));}
test('v7.229 offline signed reservation replay and separate witness pair',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f),r=Z.verifyHistory(x.a.t);assert.equal(r.reservation_count,1);assert.equal(r.ledger_signatures_verified,2);assert.equal(r.reservation_signatures_verified,2);assert.equal(r.global_single_use_verified,false);}));
test('v7.229 third store identity distinct and publication signer excluded',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);assert.throws(()=>Z.genesisFor({...x.policy,reservation_store_sha256:x.policy.publication_store_sha256}),/Three distinct/);const policy={...x.policy,witnesses:x.source.publication.policy.witnesses},g=Z.genesisFor(policy),h={...x.t0,policy,pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g}};assert.throws(()=>Z.proposal({history:h,source:x.source,challenge:sha('new')}),/witness role overlap/);}));
test('v7.229 reservation source and original signatures independently verified',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f),r={...x.source.reservation,payload:{...x.source.reservation.payload,claim_sha256:'0'.repeat(64)}};assert.throws(()=>Z.proposal({history:x.t0,source:{...x.source,reservation:r,external_reservation_sha256:S.receiptDigest(r)},challenge:sha('bad')}),/Reservation source mismatch/);assert.throws(()=>Z.proposal({history:x.t0,source:{...x.source,reservation:{...x.source.reservation,signatures:x.source.reservation.signatures.slice(0,1)}},challenge:sha('bad')}),/Two Reservation/);}));
test('v7.229 independent receipt and repeated ticket challenge refused',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);assert.throws(()=>Z.proposal({history:x.t0,source:{...x.source,external_reservation_sha256:'0'.repeat(64)},challenge:sha('bad')}),/receipt mismatch/);assert.throws(()=>Z.proposal({history:x.a.t,source:x.source,challenge:sha('new')}),/already recorded/);assert.throws(()=>Z.proposal({history:x.t0,source:x.source,challenge:x.source.reservation.payload.challenge}),/challenge replay/);}));
test('v7.229 external floor and split view refused',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);assert.throws(()=>Z.verifyHistory({...x.a.t,pins:{...x.a.t.pins,floor_sha256:'0'.repeat(64)}}),/Reservation floor mismatch/);assert.throws(()=>Z.verifyHistory({...x.a.t,external_observations:[{position:1,record_sha256:'0'.repeat(64)}]}),/Conflicting reservation/);}));
test('v7.229 durable third-store record and anchored read-only recovery',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);Z.append({directory:f,record:x.a.r,trust:x.a.t,previous_trust:x.t0});assert.equal(Z.recover({directory:f,trust:x.a.t}).reservation_count,1);assert.throws(()=>Z.recover({directory:e,trust:x.a.t}),/storage identity mismatch/);assert.throws(()=>Z.append({directory:f,record:x.a.r,trust:x.a.t}),/previous anchors/);assert.equal(Z.recover({directory:f,trust:x.a.t}).writer_lock_present,true);}));
test('v7.229 actual failed acquisition is auditable against third-store commitment',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);x.acquire();Z.append({directory:f,record:x.a.r,trust:x.a.t,previous_trust:x.t0});assert.equal(Z.audit(x.args).reservation_bytes_verified,true);fs.unlinkSync(x.x.file);fs.unlinkSync(x.x.local);assert.throws(()=>Z.audit(x.args),/Invalid or oversized/);assert.equal(Z.recover({directory:f,trust:x.a.t}).reservation_count,1);}));
test('v7.229 simultaneous rollback of ticket and publication detected by retained anchor',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);x.acquire();Z.append({directory:f,record:x.a.r,trust:x.a.t,previous_trust:x.t0});fs.unlinkSync(x.x.file);fs.unlinkSync(path.join(e,'consumption-publication-0001.json'));fs.unlinkSync(path.join(d,'prospective-'+x.source.reservation.payload.challenge+'.claimed.json'));const old=x.x.x.t0;assert.throws(()=>Z.audit({...x.args,publication:old,external_publication_pins:old.pins}),/Publication rollback/);assert.throws(()=>Z.audit(x.args),/Invalid floor/);assert.equal(Z.recover({directory:f,trust:x.a.t}).reservation_count,1);}));
test('v7.229 independent ledger pins and missing third-store record reject',()=>triple((d,e,f)=>{const x=historyFixture(d,e,f);assert.throws(()=>Z.audit({...x.args,external_pins:{...x.a.t.pins,head_sha256:'0'.repeat(64)}}),/Independent reservation anchors mismatch/);assert.throws(()=>Z.recover({directory:f,trust:x.a.t}),/Invalid floor/);}));
