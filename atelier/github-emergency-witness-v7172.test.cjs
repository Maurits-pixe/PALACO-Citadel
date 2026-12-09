'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {BASELINE,sha,digest,buildManifest,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
const {createLedger,receiptFor}=require('./github-execution-evidence-v7168.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const {runtimeEnvelope}=require('./github-runtime-witness-v7170.cjs');
const {transitionPayload,messageFor}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest,verifyRecoveryHistory,recoveredRuntimePayload,verifyRecoveredRuntime}=require('./github-emergency-witness-v7172.cjs');
function fixture(){
 const manifest=buildManifest(process.env.PALACO_PROVENANCE_BASELINE),ledger=createLedger();
 const frame={sha256:'a'.repeat(64),input_sha256:'b'.repeat(64)},out='c'.repeat(64);
 const expectedChallenge=ledger.challenge(frame,out,'d'.repeat(64),'e'.repeat(64));
 const result={schema:'palaco.citadel.cross-process-mutation/1',frame_sha256:frame.sha256,input_sha256:frame.input_sha256,output_sha256:out,
 outcomes:PROBES.map(p=>({name:p.name,outcome:'EXPECTED_REJECTION'})),restored:true,all_expected:true,authorization:'DENY',release_approved:false};
 const receipt=receiptFor(expectedChallenge,result);
 const required=['github-execution-worker-v7168.cjs','github-context-worker-v7167.cjs','github-receipt-witness-history-checkpoint-publication-receipts.cjs'];
 const loaded=manifest.rows.filter(r=>required.includes(r.name));
 const closure={baseline:BASELINE,manifest_sha256:manifest.manifest_sha256,loaded,loaded_sha256:digest('loaded',loaded)};
 const expectedRuntime={schema:'palaco.citadel.node-runtime-measurement/1',binary_sha256:'f'.repeat(64),binary_bytes:123,node_version:'v22.1.0',platform:'linux',arch:'x64',modules_abi:'127',openssl:'3.0.0'};
 const e=runtimeEnvelope(envelopeFor(receipt,closure),expectedRuntime);
 return {e,expectedChallenge,manifest,expectedRuntime};
}

function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'}),revoked:false}};}
function sign(keys,message){return keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,message,k.privateKey).toString('base64url')}));}
function make(){
 const a=key('aaa'),b=key('bbb'),c=key('ccc'),d=key('ddd'),g1=key('gov-a'),g2=key('gov-b');
 const governance=[g1,g2].map(({member:{revoked,...m}})=>m),genesis={revision:1,members:[a.member,b.member]};
 const next={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const g=genesisDigest(genesis,governance),incident={id:'loss-001',evidence_sha256:'a'.repeat(64),reason:'KEY_LOSS',affected_ids:['aaa']};
 const p=emergencyPayload({previous:genesis,next,previous_history_sha256:g,incident,governance});
 const entry={kind:'EMERGENCY',transition:{payload:p,governance_signatures:sign([g1,g2],emergencyMessage('governance',p)),successor_signatures:sign([b,c],emergencyMessage('successor',p))}};
 const head=entryDigest(g,entry),history={genesis,governance,entries:[entry],pins:{genesis_sha256:g,head_sha256:head,floor_revision:2,floor_sha256:head,governance_sha256:governanceDigest(governance)},externalIncidents:[{id:incident.id,evidence_sha256:incident.evidence_sha256}]};
 return {a,b,c,d,g1,g2,governance,genesis,next,g,incident,entry,history};
}
function withEntry(x,entry){const head=entryDigest(x.g,entry);return {...x.history,entries:[entry],pins:{...x.history.pins,head_sha256:head,floor_sha256:head}};}
test('v7.172 emergency succession succeeds without lost predecessor key',()=>{const x=make(),r=verifyRecoveryHistory(x.history);assert.equal(r.emergency_transitions,1);assert.equal(r.revision,2);assert.equal(r.roster.members[0].revoked,true);assert.equal(r.authorization,'DENY');});
test('v7.172 requires two governance signatures',()=>{const x=make(),e={...x.entry,transition:{...x.entry.transition,governance_signatures:x.entry.transition.governance_signatures.slice(0,1)}};assert.throws(()=>verifyRecoveryHistory(withEntry(x,e)),/Two signatures/);});
test('v7.172 requires successor consent',()=>{const x=make(),e={...x.entry,transition:{...x.entry.transition,successor_signatures:x.entry.transition.successor_signatures.slice(0,1)}};assert.throws(()=>verifyRecoveryHistory(withEntry(x,e)),/Two signatures/);});
test('v7.172 refuses governance role overlap',()=>{const x=make(),{revoked,...m}=x.a.member;assert.throws(()=>emergencyPayload({previous:x.genesis,next:x.next,previous_history_sha256:x.g,incident:x.incident,governance:[m,x.governance[1]]}),/overlap/);});
test('v7.172 refuses replacement governance anchor',()=>{const x=make();assert.throws(()=>verifyRecoveryHistory({...x.history,pins:{...x.history.pins,governance_sha256:'0'.repeat(64)}}),/Governance anchor mismatch/);});
test('v7.172 rejects missing, mismatched or unused incident anchors',()=>{const x=make();for(const externalIncidents of [[],[{id:x.incident.id,evidence_sha256:'0'.repeat(64)}],[...x.history.externalIncidents,{id:'extra',evidence_sha256:'b'.repeat(64)}]])assert.throws(()=>verifyRecoveryHistory({...x.history,externalIncidents}),/Incident anchor|Unused incident/);});
test('v7.172 rejects wrong affected identity list',()=>{const x=make();assert.throws(()=>emergencyPayload({previous:x.genesis,next:x.next,previous_history_sha256:x.g,incident:{...x.incident,affected_ids:['bbb']},governance:x.governance}),/affected identities/);});
test('v7.172 rejects revocation reversal after recovery',()=>{const x=make(),r={revision:3,members:[x.a.member,x.b.member,{...x.c.member,revoked:true}]};assert.throws(()=>emergencyPayload({previous:x.next,next:r,previous_history_sha256:x.history.pins.head_sha256,incident:{...x.incident,affected_ids:['ccc']},governance:x.governance}),/Permanent revocation/);});
test('v7.172 rejects rollback and forked history anchors',()=>{const x=make();assert.throws(()=>verifyRecoveryHistory({...x.history,entries:[],externalIncidents:[],pins:{...x.history.pins,head_sha256:x.g}}),/Rollback floor/);assert.throws(()=>verifyRecoveryHistory({...x.history,pins:{...x.history.pins,head_sha256:'0'.repeat(64)}}),/History head/);});
test('v7.172 rejects cross-role signatures',()=>{const x=make(),t=x.entry.transition,e={...x.entry,transition:{...t,successor_signatures:sign([x.b,x.c],emergencyMessage('governance',t.payload))}};assert.throws(()=>verifyRecoveryHistory(withEntry(x,e)),/Signature rejected/);});
test('v7.172 rejects forged history predecessor even with rehashed entry',()=>{const x=make(),t=x.entry.transition,e={...x.entry,transition:{...t,payload:{...t.payload,previous_history_sha256:'0'.repeat(64)}}};assert.throws(()=>verifyRecoveryHistory(withEntry(x,e)),/Emergency payload mismatch/);});
test('v7.172 regular successor transition after emergency retains all old identities',()=>{const x=make(),next={revision:3,members:[{...x.a.member,revoked:true},{...x.b.member,revoked:true},x.c.member,x.d.member]},p=transitionPayload(x.next,next);
 const e={kind:'REGULAR',transition:{payload:p,predecessor_signatures:sign([x.b,x.c],messageFor('predecessor',p)),successor_signatures:sign([x.c,x.d],messageFor('successor',p))}};
 const head=entryDigest(x.history.pins.head_sha256,e),r=verifyRecoveryHistory({...x.history,entries:[x.entry,e],pins:{...x.history.pins,head_sha256:head}});assert.equal(r.revision,3);assert.equal(r.emergency_transitions,1);assert.equal(r.roster.members[0].revoked,true);
});
test('v7.172 rejects repeated incident ID across distinct emergency transitions',()=>{const x=make(),next={revision:3,members:[{...x.a.member,revoked:true},{...x.b.member,revoked:true},x.c.member,x.d.member]};
 const p=emergencyPayload({previous:x.next,next,previous_history_sha256:x.history.pins.head_sha256,incident:{...x.incident,affected_ids:['bbb']},governance:x.governance});
 const e={kind:'EMERGENCY',transition:{payload:p,governance_signatures:sign([x.g1,x.g2],emergencyMessage('governance',p)),successor_signatures:sign([x.c,x.d],emergencyMessage('successor',p))}};
 assert.throws(()=>verifyRecoveryHistory({...x.history,entries:[x.entry,e],pins:{...x.history.pins,head_sha256:entryDigest(x.history.pins.head_sha256,e)}}),/reused/);
});
function runtime(){const x=make(),f=fixture(),v=verifyRecoveryHistory(x.history),payload=recoveredRuntimePayload(f.e,v);
 return {...x,...f,trust:{history:x.history,expectedChallenge:f.expectedChallenge,manifest:f.manifest,expectedRuntime:f.expectedRuntime,externalEvidenceSha:f.e.evidence_sha256,payload,signatures:sign([x.b,x.c],emergencyMessage('runtime',payload))}};}
test('v7.172 verifies runtime evidence under recovered roster and exact history head',()=>{const x=runtime(),r=verifyRecoveredRuntime(x.e,x.trust);assert.equal(r.witness_signatures_verified,2);assert.equal(r.incident_truth_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.172 refuses revoked signer or altered recovery head',()=>{const x=runtime();assert.throws(()=>verifyRecoveredRuntime(x.e,{...x.trust,signatures:sign([x.a,x.b],emergencyMessage('runtime',x.trust.payload))}),/Wrong or revoked/);assert.throws(()=>verifyRecoveredRuntime(x.e,{...x.trust,payload:{...x.trust.payload,history_head_sha256:'0'.repeat(64)}}),/payload mismatch/);});
