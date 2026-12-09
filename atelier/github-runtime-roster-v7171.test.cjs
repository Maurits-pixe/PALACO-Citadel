'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {BASELINE,sha,digest,buildManifest,envelopeFor}=require('./github-dependency-provenance-v7169.cjs');
const {createLedger,receiptFor}=require('./github-execution-evidence-v7168.cjs');
const {PROBES}=require('./github-mutation-replay-v7166.cjs');
const {runtimeEnvelope}=require('./github-runtime-witness-v7170.cjs');
const {rosterDigest,transitionPayload,messageFor,verifyHistory,runtimePayload,verifyRuntimeAttestation}=require('./github-runtime-roster-v7171.cjs');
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
function sign(keys,role,payload){return keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,messageFor(role,payload),k.privateKey).toString('base64url')}));}
function make(){
 const a=key('aaa'),b=key('bbb'),c=key('ccc'),d=key('ddd');
 const genesis={revision:1,members:[a.member,b.member]};
 const next={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const p=transitionPayload(genesis,next),t={payload:p,predecessor_signatures:sign([a,b],'predecessor',p),successor_signatures:sign([b,c],'successor',p)};
 const pins={genesis_sha256:rosterDigest(genesis),head_sha256:rosterDigest(next),floor_revision:2,floor_sha256:rosterDigest(next)};
 return {a,b,c,d,genesis,next,t,history:{genesis,transitions:[t],pins}};
}
function runtime(){const x=make(),f=fixture(),payload=runtimePayload(f.e,x.next);
 return {...x,...f,trust:{history:x.history,expectedChallenge:f.expectedChallenge,manifest:f.manifest,expectedRuntime:f.expectedRuntime,externalEvidenceSha:f.e.evidence_sha256,payload,signatures:sign([x.b,x.c],'runtime',payload)}};}
test('v7.171 two predecessor and two successor signatures bind transition',()=>{const x=make(),r=verifyHistory(x.history);assert.equal(r.revision,2);assert.equal(r.verified_transitions,1);assert.equal(r.roster.members[0].revoked,true);});
test('v7.171 genesis requires independent exact anchors',()=>{const x=make(),p=rosterDigest(x.genesis);assert.equal(verifyHistory({genesis:x.genesis,transitions:[],pins:{genesis_sha256:p,head_sha256:p,floor_revision:1,floor_sha256:p}}).revision,1);});
test('v7.171 rejects rollback to old roster despite valid genesis',()=>{const x=make();assert.throws(()=>verifyHistory({...x.history,transitions:[],pins:{...x.history.pins,head_sha256:rosterDigest(x.genesis)}}),/Rollback floor/);});
test('v7.171 rejects missing identity or substituted key',()=>{const x=make();assert.throws(()=>transitionPayload(x.genesis,{revision:2,members:[x.b.member,x.c.member]}),/removed/);assert.throws(()=>transitionPayload(x.genesis,{revision:2,members:[{...x.c.member,id:'aaa'},x.b.member]}),/substitution/);});
test('v7.171 rejects reinstatement of revoked key',()=>{const x=make();assert.throws(()=>transitionPayload(x.next,{revision:3,members:[x.a.member,x.b.member,{...x.c.member,revoked:true}]}),/Permanent revocation/);});
test('v7.171 rejects duplicate key across identities',()=>{const x=make();assert.throws(()=>rosterDigest({revision:1,members:[x.a.member,{...x.a.member,id:'bbb'}]}),/duplicate key/);});
test('v7.171 rejects missing successor consent',()=>{const x=make();assert.throws(()=>verifyHistory({...x.history,transitions:[{...x.t,successor_signatures:x.t.successor_signatures.slice(0,1)}]}),/Two signatures/);});
test('v7.171 rejects signature reuse across roles',()=>{const x=make();assert.throws(()=>verifyHistory({...x.history,transitions:[{...x.t,successor_signatures:sign([x.b,x.c],'predecessor',x.t.payload)}]}),/signature rejected/);});
test('v7.171 rejects forged predecessor signature',()=>{const x=make(),s=x.t.predecessor_signatures.map(z=>({...z}));s[0].signature=Buffer.alloc(64).toString('base64url');assert.throws(()=>verifyHistory({...x.history,transitions:[{...x.t,predecessor_signatures:s}]}),/signature rejected/);});
test('v7.171 rejects forged floor even with valid head',()=>{const x=make();assert.throws(()=>verifyHistory({...x.history,pins:{...x.history.pins,floor_sha256:'0'.repeat(64)}}),/Rollback floor/);});
test('v7.171 validates runtime evidence with roster-bound active identities',()=>{const x=runtime(),r=verifyRuntimeAttestation(x.e,x.trust);assert.equal(r.witness_signatures_verified,2);assert.equal(r.roster_revision,2);assert.equal(r.runtime_execution_truth_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.171 revoked signer cannot attest under latest roster',()=>{const x=runtime();assert.throws(()=>verifyRuntimeAttestation(x.e,{...x.trust,signatures:sign([x.a,x.b],'runtime',x.trust.payload)}),/Wrong or revoked/);});
test('v7.171 rejects relabelled witness identity',()=>{const x=runtime();const s=x.trust.signatures.map(z=>({...z}));s[0].id='other';assert.throws(()=>verifyRuntimeAttestation(x.e,{...x.trust,signatures:s}),/Wrong or revoked/);});
test('v7.171 rejects prior roster payload or evidence anchor',()=>{const x=runtime();assert.throws(()=>verifyRuntimeAttestation(x.e,{...x.trust,payload:runtimePayload(x.e,x.genesis)}),/roster binding/);assert.throws(()=>verifyRuntimeAttestation(x.e,{...x.trust,externalEvidenceSha:'0'.repeat(64)}),/External evidence/);});
