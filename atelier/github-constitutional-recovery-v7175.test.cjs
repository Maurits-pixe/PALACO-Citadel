'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {sha}=require('./github-dependency-provenance-v7169.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest}=require('./github-emergency-witness-v7172.cjs');
const {startState,eventPayload,messageFor,checkpointPayload,advance}=require('./github-governance-checkpoints-v7173.cjs');
const {FILE,LOCK,snapshotText,recover,commit}=require('./github-atomic-constitutional-registry-v7174.cjs');
const {MAX_LOCK_BYTES,observeRecovery,witnessDigest,payloadFor,messageFor:recoveryMessage,recoveryDigest,verifyRecoveryAttestation}=require('./github-constitutional-recovery-v7175.cjs');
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
function emergency(x,incidentId='loss-002'){
 const next={revision:3,members:[{...x.a.member,revoked:true},{...x.b.member,revoked:true},x.c.member,x.d.member]};
 const incident={id:incidentId,evidence_sha256:'b'.repeat(64),reason:'KEY_COMPROMISE',affected_ids:['bbb']};
 const entry=wrapEvent(x.after,'RUNTIME_EMERGENCY',next,[x.g2,x.g3],[x.c,x.d],[x.cp1,x.cp2],incident);
 const after=advance(x.after,entry);
 return {after,entry,incident,history:{...x.history,entries:[x.entry,entry],pins:{...x.history.pins,head_sha256:after.head_sha256},externalIncidents:[{id:incident.id,evidence_sha256:incident.evidence_sha256}]}};
}

function args(directory,h){const {entries,pins,...context}=h;return {directory,entries,pins,context,expected_snapshot_sha256:sha(Buffer.from(snapshotText(entries)))};}
function fixture(fn){const directory=fs.mkdtempSync(path.join(os.tmpdir(),'citadel-7174-'));try{const x=setup(),y=emergency(x),a=args(directory,x.history),b={...args(directory,y.history),previous_pins:a.pins,previous_snapshot_sha256:a.expected_snapshot_sha256};fn({directory,x,y,a,b,file:path.join(directory,FILE),lock:path.join(directory,LOCK)});}finally{fs.rmSync(directory,{recursive:true,force:true});}}

function attested(a,keys){
 const witnesses=fixed(keys),observation=observeRecovery(a),external_storage_id='store-001',external_recovery_id='recovery-001';
 const payload=payloadFor({storage_id:external_storage_id,recovery_id:external_recovery_id,observation,witnesses});
 const signatures=sign(keys,recoveryMessage(payload));
 return {...a,external_storage_id,external_recovery_id,witnesses,payload,signatures,external_witness_roster_sha256:witnessDigest(witnesses),
 external_recovery_sha256:recoveryDigest(payload,signatures),spent_ids:[],external_observations:[]};
}
function scenario(fn){fixture(o=>{commit(o.a);const keys=[key('recovery-a'),key('recovery-b')];fn({...o,keys});});}
test('v7.175 verifies two recovery witnesses for absent lock without crash claim',()=>scenario(({a,keys})=>{const r=verifyRecoveryAttestation(attested(a,keys));assert.equal(r.lock_present,false);assert.equal(r.witness_signatures_verified,2);assert.equal(r.actual_crash_verified,false);assert.equal(r.authorization,'DENY');}));
test('v7.175 retained lock exact bytes bound and never cleared',()=>scenario(({a,keys,lock})=>{fs.writeFileSync(lock,'interrupted');const r=verifyRecoveryAttestation(attested(a,keys));assert.equal(r.lock_sha256,sha(Buffer.from('interrupted')));assert.equal(r.lock_byte_count,11);assert.equal(r.lock_clearance_approved,false);assert.equal(fs.readFileSync(lock,'utf8'),'interrupted');}));
test('v7.175 empty lock distinguished from absence',()=>scenario(({a,keys,lock})=>{fs.writeFileSync(lock,'');const r=verifyRecoveryAttestation(attested(a,keys));assert.equal(r.lock_present,true);assert.equal(r.lock_byte_count,0);assert.equal(r.lock_sha256,sha(Buffer.alloc(0)));}));
test('v7.175 changed lock bytes invalidate prior signed observation',()=>scenario(({a,keys,lock})=>{fs.writeFileSync(lock,'before');const t=attested(a,keys);fs.writeFileSync(lock,'after');assert.throws(()=>verifyRecoveryAttestation(t),/observation mismatch/);}));
test('v7.175 absent lock cannot replace signed retained lock',()=>scenario(({a,keys,lock})=>{fs.writeFileSync(lock,'interrupted');const t=attested(a,keys);fs.unlinkSync(lock);assert.throws(()=>verifyRecoveryAttestation(t),/observation mismatch/);}));
test('v7.175 rejects oversized, symbolic and hardlinked locks',()=>scenario(({a,lock,directory})=>{fs.writeFileSync(lock,Buffer.alloc(MAX_LOCK_BYTES+1));assert.throws(()=>observeRecovery(a),/oversized/);fs.unlinkSync(lock);const other=path.join(directory,'other');fs.writeFileSync(other,'lock');fs.linkSync(other,lock);assert.throws(()=>observeRecovery(a),/Invalid/);fs.unlinkSync(lock);fs.symlinkSync(other,lock);assert.throws(()=>observeRecovery(a),/Invalid/);}));
test('v7.175 rejects historical revoked runtime or governance key overlap',()=>scenario(({a,x,keys})=>{assert.throws(()=>attested(a,[x.a,keys[0]]),/overlaps/);assert.throws(()=>attested(a,[x.g1,keys[0]]),/overlaps/);}));
test('v7.175 rejects checkpoint identity or key reuse',()=>scenario(({a,x,keys})=>{assert.throws(()=>attested(a,[x.cp1,keys[0]]),/overlaps/);}));
test('v7.175 rejects wrong witness roster pin',()=>scenario(({a,keys})=>{const t=attested(a,keys);assert.throws(()=>verifyRecoveryAttestation({...t,external_witness_roster_sha256:'0'.repeat(64)}),/roster anchor/);}));
test('v7.175 rejects missing and forged recovery signatures',()=>scenario(({a,keys})=>{const t=attested(a,keys);assert.throws(()=>verifyRecoveryAttestation({...t,signatures:t.signatures.slice(0,1)}),/Two recovery/);const s=t.signatures.map(z=>({...z}));s[0].signature=Buffer.alloc(64).toString('base64url');assert.throws(()=>verifyRecoveryAttestation({...t,signatures:s}),/signature rejected/);}));
test('v7.175 rejects replay and conflicting external observation',()=>scenario(({a,keys})=>{const t=attested(a,keys);assert.throws(()=>verifyRecoveryAttestation({...t,spent_ids:[t.external_recovery_id]}),/replay/);assert.throws(()=>verifyRecoveryAttestation({...t,external_observations:[{recovery_id:t.external_recovery_id,recovery_sha256:'0'.repeat(64)}]}),/Conflicting/);}));
test('v7.175 rejects contradictory observations even for another recovery ID',()=>scenario(({a,keys})=>{const t=attested(a,keys);assert.throws(()=>verifyRecoveryAttestation({...t,external_observations:[{recovery_id:'other-001',recovery_sha256:'a'.repeat(64)},{recovery_id:'other-001',recovery_sha256:'b'.repeat(64)}]}),/split view/);}));
test('v7.175 accepts matching independent observation and rejects changed receipt digest',()=>scenario(({a,keys})=>{const t=attested(a,keys);assert.equal(verifyRecoveryAttestation({...t,external_observations:[{recovery_id:t.external_recovery_id,recovery_sha256:t.external_recovery_sha256}]}).recovery_sha256,t.external_recovery_sha256);assert.throws(()=>verifyRecoveryAttestation({...t,external_recovery_sha256:'0'.repeat(64)}),/digest mismatch/);}));
test('v7.175 rejects altered storage identity and rollback floor',()=>scenario(({a,keys,x})=>{const t=attested(a,keys);assert.throws(()=>verifyRecoveryAttestation({...t,external_storage_id:'store-other'}),/observation mismatch/);assert.throws(()=>verifyRecoveryAttestation({...t,pins:{...t.pins,floor_position:0,floor_sha256:x.state.head_sha256}}),/observation mismatch/);}));
test('v7.175 later snapshot invalidates previously signed observation',()=>scenario(({a,b,keys})=>{const t=attested(a,keys);commit(b);assert.throws(()=>verifyRecoveryAttestation(t),/external digest/);}));
test('v7.175 retained failure lock supports review only and blocks further writes',()=>scenario(({a,b,keys,lock})=>{assert.throws(()=>commit({...b,previous_snapshot_sha256:'0'.repeat(64)}));const r=verifyRecoveryAttestation(attested(a,keys));assert.equal(r.lock_present,true);assert.equal(r.writer_death_verified,false);assert.ok(fs.existsSync(lock));assert.throws(()=>commit(b),e=>e.code==='EEXIST');}));
