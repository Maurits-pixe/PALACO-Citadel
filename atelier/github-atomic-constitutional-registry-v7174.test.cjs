'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {sha}=require('./github-dependency-provenance-v7169.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest}=require('./github-emergency-witness-v7172.cjs');
const {startState,eventPayload,messageFor,checkpointPayload,advance}=require('./github-governance-checkpoints-v7173.cjs');
const {FILE,LOCK,snapshotText,recover,commit}=require('./github-atomic-constitutional-registry-v7174.cjs');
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
test('v7.174 first snapshot and read-only recovery reverify exact original history',()=>fixture(({a,file})=>{assert.equal(commit(a).checkpoint_count,1);const r=recover(a);assert.equal(r.verified.position,1);assert.equal(r.lock_present,false);assert.equal(sha(fs.readFileSync(file)),a.expected_snapshot_sha256);assert.equal(r.authorization,'DENY');}));
test('v7.174 append emergency with new external incident and exact predecessor',()=>fixture(({a,b})=>{commit(a);assert.equal(commit(b).checkpoint_count,2);const r=recover(b);assert.equal(r.verified.emergency_transitions,1);assert.equal(r.verified.position,2);}));
test('v7.174 future observation valid for new snapshot not incorrectly used for predecessor',()=>fixture(({a,b,y})=>{commit(a);b.context.externalObservations=[{position:2,head_sha256:y.after.head_sha256}];assert.equal(commit(b).checkpoint_count,2);}));
test('v7.174 wrong next digest refused before lock acquisition',()=>fixture(({a,lock,file})=>{assert.throws(()=>commit({...a,expected_snapshot_sha256:'0'.repeat(64)}),/external digest/);assert.equal(fs.existsSync(lock),false);assert.equal(fs.existsSync(file),false);}));
test('v7.174 invalid predecessor leaves lock and committed bytes unchanged',()=>fixture(({a,b,file,lock})=>{commit(a);const old=fs.readFileSync(file);assert.throws(()=>commit({...b,previous_snapshot_sha256:'0'.repeat(64)}),/external digest/);assert.ok(fs.existsSync(lock));assert.deepEqual(fs.readFileSync(file),old);assert.equal(recover(a).lock_present,true);}));
test('v7.174 active lock blocks cooperating writer without clearing lock',()=>fixture(({a,b,lock})=>{commit(a);fs.writeFileSync(lock,'manual recovery required');assert.throws(()=>commit(b),e=>e.code==='EEXIST');assert.equal(fs.readFileSync(lock,'utf8'),'manual recovery required');}));
test('v7.174 refuses stale snapshot after committed append',()=>fixture(({a,b})=>{commit(a);commit(b);assert.throws(()=>recover(a),/external digest/);}));
test('v7.174 refuses rehashed noncanonical snapshot',()=>fixture(({a,file})=>{commit(a);const bytes=Buffer.concat([fs.readFileSync(file),Buffer.from(' ')]);fs.writeFileSync(file,bytes);assert.throws(()=>recover({...a,expected_snapshot_sha256:sha(bytes)}),/Non-exact/);}));
test('v7.174 rejects invalid UTF8 before parsing even with matching digest',()=>fixture(({a,file})=>{commit(a);const bytes=Buffer.from([255]);fs.writeFileSync(file,bytes);assert.throws(()=>recover({...a,expected_snapshot_sha256:sha(bytes)}));}));
test('v7.174 refuses missing independent predecessor and retains lock',()=>fixture(({a,b,lock})=>{commit(a);delete b.previous_pins;assert.throws(()=>commit(b),/predecessor anchors/);assert.ok(fs.existsSync(lock));}));
test('v7.174 refuses initial multi-entry snapshot',()=>fixture(({b,lock})=>{delete b.previous_pins;delete b.previous_snapshot_sha256;assert.throws(()=>commit(b),/exactly one entry/);assert.ok(fs.existsSync(lock));}));
test('v7.174 rollback floor may not decrease',()=>fixture(({a,b,x,lock})=>{commit(a);b.pins={...b.pins,floor_position:0,floor_sha256:x.state.head_sha256};assert.throws(()=>commit(b),/Rollback floor regression/);assert.ok(fs.existsSync(lock));}));
test('v7.174 rejects symlink or hardlinked committed file',()=>fixture(({a,file,directory})=>{commit(a);const other=path.join(directory,'other');fs.linkSync(file,other);assert.throws(()=>recover(a),/Invalid checkpoint storage file/);fs.unlinkSync(other);fs.renameSync(file,other);fs.symlinkSync(other,file);assert.throws(()=>recover(a),/Invalid checkpoint storage file/);}));
test('v7.174 orphan temporary file never promoted and missing snapshot refused',()=>fixture(({a,directory})=>{fs.writeFileSync(path.join(directory,'.constitutional-orphan.tmp'),snapshotText(a.entries));assert.throws(()=>recover(a),/Missing committed snapshot/);}));
test('v7.174 repeated event snapshot cannot be committed as append',()=>fixture(({a,lock})=>{commit(a);assert.throws(()=>commit({...a,previous_pins:a.pins,previous_snapshot_sha256:a.expected_snapshot_sha256}),/Exactly one/);assert.ok(fs.existsSync(lock));}));
test('v7.174 read-only recovery with retained lock never authorizes clearing',()=>fixture(({a,lock})=>{commit(a);fs.writeFileSync(lock,'interrupted');const r=recover(a);assert.equal(r.lock_clearance_approved,false);assert.equal(r.release_approved,false);assert.equal(fs.readFileSync(lock,'utf8'),'interrupted');}));
