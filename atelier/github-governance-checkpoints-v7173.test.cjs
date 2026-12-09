'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {BASELINE,sha,digest,buildManifest,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
const {createLedger,receiptFor}=require('./github-execution-evidence-v7168.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const {runtimeEnvelope}=require('./github-runtime-witness-v7170.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest}=require('./github-emergency-witness-v7172.cjs');
const {startState,eventPayload,messageFor,checkpointPayload,advance,verifyHistory,attestationPayload,verifyAttestation}=require('./github-governance-checkpoints-v7173.cjs');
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

const fixed=keys=>keys.map(({member:{revoked,...m}})=>m);
function wrapEvent(state,kind,next,authorizers,successors,checkpoints,incident){
 const payload=eventPayload(state,{kind,next,incident});
 const event={payload,authorizer_signatures:sign(authorizers,messageFor(kind==='GOVERNANCE'?'governance-predecessor':kind==='RUNTIME_EMERGENCY'?'emergency-governance':'runtime-predecessor',payload)),
 successor_signatures:sign(successors,messageFor(kind==='GOVERNANCE'?'governance-successor':'runtime-successor',payload))};
 const cp=checkpointPayload(event);return {event,checkpoint_payload:cp,checkpoint_signatures:sign(checkpoints,messageFor('checkpoint',cp))};
}
function setup(){
 const x=make(),cp1=key('cp-a'),cp2=key('cp-b'),g3=key('gov-c'),checkpoints=fixed([cp1,cp2]);
 const state=startState(x.history,checkpoints);
 const next={revision:2,members:[{...x.g1.member,revoked:true},x.g2.member,g3.member]};
 const entry=wrapEvent(state,'GOVERNANCE',next,[x.g1,x.g2],[x.g2,g3],[cp1,cp2]);
 const after=advance(state,entry);
 const history={base:x.history,checkpoints,entries:[entry],pins:{genesis_sha256:state.head_sha256,head_sha256:after.head_sha256,floor_position:1,floor_sha256:after.head_sha256,checkpoint_sha256:rosterDigest(state.checkpoint)},externalIncidents:[],externalObservations:[]};
 return {...x,cp1,cp2,g3,state,next,entry,after,history};
}
test('v7.173 full legacy recovery replay and independently checkpointed governance succession',()=>{const x=setup(),r=verifyHistory(x.history);assert.equal(r.governance_transitions,1);assert.equal(r.checkpoint_signatures_verified,2);assert.equal(r.governance.members[0].revoked,true);assert.equal(r.authorization,'DENY');});
test('v7.173 requires successor governance consent',()=>{const x=setup(),e={...x.entry,event:{...x.entry.event,successor_signatures:x.entry.event.successor_signatures.slice(0,1)}};assert.throws(()=>advance(x.state,e),/Two signatures/);});
test('v7.173 requires predecessor governance consent',()=>{const x=setup(),e={...x.entry,event:{...x.entry.event,authorizer_signatures:x.entry.event.authorizer_signatures.slice(0,1)}};assert.throws(()=>advance(x.state,e),/Two signatures/);});
test('v7.173 rejects missing or forged checkpoint signatures',()=>{const x=setup();assert.throws(()=>advance(x.state,{...x.entry,checkpoint_signatures:[]}),/Two signatures/);const s=x.entry.checkpoint_signatures.map(z=>({...z}));s[0].signature=Buffer.alloc(64).toString('base64url');assert.throws(()=>advance(x.state,{...x.entry,checkpoint_signatures:s}),/Signature rejected/);});
test('v7.173 checkpoint must bind exact event and predecessor',()=>{const x=setup();assert.throws(()=>advance(x.state,{...x.entry,checkpoint_payload:{...x.entry.checkpoint_payload,previous_sha256:'0'.repeat(64)}}),/Checkpoint payload mismatch/);});
test('v7.173 rejects rollback and conflicting observations',()=>{const x=setup();assert.throws(()=>verifyHistory({...x.history,entries:[],pins:{...x.history.pins,head_sha256:x.state.head_sha256}}),/Rollback floor/);assert.throws(()=>verifyHistory({...x.history,externalObservations:[{position:1,head_sha256:'0'.repeat(64)}]}),/Conflicting/);});
test('v7.173 rejects future observation and accepts exact historical observations',()=>{const x=setup();assert.equal(verifyHistory({...x.history,externalObservations:[{position:0,head_sha256:x.state.head_sha256},{position:1,head_sha256:x.after.head_sha256}]}).position,1);assert.throws(()=>verifyHistory({...x.history,externalObservations:[{position:2,head_sha256:x.after.head_sha256}]}),/future/);});
test('v7.173 checkpoint roles disjoint from all historical runtime and governance keys',()=>{const x=setup();assert.throws(()=>startState(x.history.base,fixed([x.a,x.cp1])),/overlap/);assert.throws(()=>startState(x.history.base,fixed([x.cp1,x.g1])),/overlap/);});
test('v7.173 revoked governance identity cannot re-enter or disappear',()=>{const x=setup();assert.throws(()=>eventPayload(x.after,{kind:'GOVERNANCE',next:{revision:3,members:[x.g1.member,x.g2.member,{...x.g3.member,revoked:true}]}}),/Permanent revocation/);assert.throws(()=>eventPayload(x.after,{kind:'GOVERNANCE',next:{revision:3,members:[x.g2.member,x.g3.member]}}),/removed/);});
test('v7.173 historical governance key cannot be reused as runtime witness',()=>{const x=setup(),r={revision:3,members:[...x.after.runtime.members.map(m=>m.id==='bbb'?{...m,revoked:true}:m),x.g1.member]};assert.throws(()=>eventPayload(x.after,{kind:'RUNTIME_REGULAR',next:r}),/overlap/);});
function emergency(x,incidentId='loss-002'){
 const next={revision:3,members:[{...x.a.member,revoked:true},{...x.b.member,revoked:true},x.c.member,x.d.member]};
 const incident={id:incidentId,evidence_sha256:'b'.repeat(64),reason:'KEY_COMPROMISE',affected_ids:['bbb']};
 const entry=wrapEvent(x.after,'RUNTIME_EMERGENCY',next,[x.g2,x.g3],[x.c,x.d],[x.cp1,x.cp2],incident);
 const after=advance(x.after,entry);
 return {after,entry,incident,history:{...x.history,entries:[x.entry,entry],pins:{...x.history.pins,head_sha256:after.head_sha256},externalIncidents:[{id:incident.id,evidence_sha256:incident.evidence_sha256}]}};
}
test('v7.173 rotated governance can authorize later runtime emergency with independent checkpoint',()=>{const x=setup(),y=emergency(x),r=verifyHistory(y.history);assert.equal(r.position,2);assert.equal(r.emergency_transitions,1);assert.equal(r.checkpoint_signatures_verified,4);assert.equal(r.runtime.members[1].revoked,true);});
test('v7.173 refuses incident replay from legacy history',()=>{const x=setup(),y=emergency(x,x.incident.id);assert.throws(()=>verifyHistory(y.history),/previously used incident/);});
test('v7.173 refuses missing incident pin and invalid external checkpoint anchor',()=>{const x=setup(),y=emergency(x);assert.throws(()=>verifyHistory({...y.history,externalIncidents:[]}),/Incident anchor/);assert.throws(()=>verifyHistory({...x.history,pins:{...x.history.pins,checkpoint_sha256:'0'.repeat(64)}}),/Checkpoint pin/);});
test('v7.173 checkpoint-bound runtime attestation revalidates original evidence',()=>{const x=setup(),y=emergency(x),f=fixture(),payload=attestationPayload(f.e,y.after),trust={history:y.history,expectedChallenge:f.expectedChallenge,manifest:f.manifest,expectedRuntime:f.expectedRuntime,externalEvidenceSha:f.e.evidence_sha256,payload,signatures:sign([x.c,x.d],messageFor('runtime-attestation',payload))};const r=verifyAttestation(f.e,trust);assert.equal(r.witness_signatures_verified,2);assert.equal(r.checkpoint_signatures_verified,4);assert.equal(r.runtime_execution_truth_verified,false);assert.throws(()=>verifyAttestation(f.e,{...trust,payload:{...payload,history_head_sha256:'0'.repeat(64)}}),/binding mismatch/);});
