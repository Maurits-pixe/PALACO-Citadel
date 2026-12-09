'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {sha}=require('./github-dependency-provenance-v7169.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest}=require('./github-emergency-witness-v7172.cjs');
const {startState,eventPayload,messageFor,checkpointPayload,advance}=require('./github-governance-checkpoints-v7173.cjs');
const {FILE,LOCK,snapshotText,commit}=require('./github-atomic-constitutional-registry-v7174.cjs');
const {observeRecovery,witnessDigest,payloadFor,messageFor:recoveryMessage,recoveryDigest}=require('./github-constitutional-recovery-v7175.cjs');
const {append,verifyLedger,decode,MAX_LINE}=require('./github-recovery-custody-ledger-v7176.cjs');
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

function storageArgs(directory,h){const {entries,pins,...context}=h;return {directory,entries,pins,context,expected_snapshot_sha256:sha(Buffer.from(snapshotText(entries)))};}
function attested(a,storageId,recoveryId,keys){const witnesses=keys.map(({member:{revoked,...m}})=>m),observation=observeRecovery(a);
 const payload=payloadFor({storage_id:storageId,recovery_id:recoveryId,observation,witnesses}),signatures=sign(keys,recoveryMessage(payload));
 return {...a,external_storage_id:storageId,external_recovery_id:recoveryId,external_witness_roster_sha256:witnessDigest(witnesses),external_recovery_sha256:recoveryDigest(payload,signatures),witnesses,payload,signatures,spent_ids:[],external_observations:[]};}
function scenario(fn){const directory=fs.mkdtempSync(path.join(os.tmpdir(),'citadel-7176-'));try{const x=setup(),y=emergency(x),base=storageArgs(directory,x.history),next={...storageArgs(directory,y.history),previous_pins:base.pins,previous_snapshot_sha256:base.expected_snapshot_sha256};commit(base);
 const keys=[key('recovery-a'),key('recovery-b')],input=attested(base,'store-001','recovery-001',keys),anchors={storage_id:'store-001',genesis_sha256:'1'.repeat(64),head_sha256:'1'.repeat(64),floor_sequence:0,floor_sha256:'1'.repeat(64)};
 fn({directory,x,y,base,next,keys,input,anchors,file:path.join(directory,'constitutional-recovery-ledger-v7176.jsonl'),lock:path.join(directory,LOCK)});
 }finally{fs.rmSync(directory,{recursive:true,force:true});}}
function add(o,att=o.input,anchors=o.anchors,old=[]){return append({directory:o.directory,anchors,attestations:old,attestationInput:att,expected_recovery_sha256:att.external_recovery_sha256});}
test('v7.176 appends and re-verifies one independently anchored recovery receipt',()=>scenario(o=>{const r=add(o),v=verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:r.head_sha256},attestations:[o.input]});assert.equal(r.sequence,1);assert.equal(v.all_historical_attestations_reverified,true);assert.equal(v.authorization,'DENY');}));
test('v7.176 links successive receipts by predecessor digest and sequence',()=>scenario(o=>{const r1=add(o),input2=attested(o.base,'store-001','recovery-002',o.keys),r2=add(o,input2,{...o.anchors,head_sha256:r1.head_sha256},[o.input]);assert.equal(r2.sequence,2);assert.equal(verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:r2.head_sha256},attestations:[o.input,input2]}).sequence,2);}));
test('v7.176 duplicate recovery ID is refused without mutating journal',()=>scenario(o=>{add(o);const before=fs.readFileSync(o.file),e=decode(before)[0];assert.throws(()=>add(o,o.input,{...o.anchors,head_sha256:e.entry_sha256},[o.input]),/Duplicate/);assert.deepEqual(fs.readFileSync(o.file),before);}));
test('v7.176 changed signatures fail full historical replay',()=>scenario(o=>{const r=add(o),e=decode(fs.readFileSync(o.file))[0],bad={...o.input,signatures:o.input.signatures.map((s,i)=>i? s:{...s,signature:Buffer.alloc(64).toString('base64url')})};assert.throws(()=>verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:e.entry_sha256},attestations:[bad]}));}));
test('v7.176 external head and floor anchors prevent rollback',()=>scenario(o=>{const r=add(o);assert.throws(()=>verifyLedger({directory:o.directory,anchors:o.anchors,attestations:[o.input]}),/External ledger head/);const e=decode(fs.readFileSync(o.file))[0];assert.throws(()=>verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:e.entry_sha256,floor_sequence:1,floor_sha256:'0'.repeat(64)},attestations:[o.input]}),/floor/);}));
test('v7.176 every historical signed attestation is required',()=>scenario(o=>{add(o);const e=decode(fs.readFileSync(o.file))[0];assert.throws(()=>verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:e.entry_sha256},attestations:[]}));}));
test('v7.176 torn tail fails closed and is never truncated',()=>scenario(o=>{add(o);fs.appendFileSync(o.file,'{"partial":');assert.throws(()=>verifyLedger({directory:o.directory,anchors:o.anchors,attestations:[o.input]}));assert.ok(fs.readFileSync(o.file).toString().endsWith('{"partial":'));}));
test('v7.176 retained writer lock blocks append and remains untouched',()=>scenario(o=>{fs.writeFileSync(o.lock,'interrupted');assert.throws(()=>add(o),e=>e.code==='EEXIST');assert.equal(fs.readFileSync(o.lock,'utf8'),'interrupted');}));
test('v7.176 rejects symlink and hardlink ledger files',()=>scenario(o=>{add(o);const other=path.join(o.directory,'other');fs.linkSync(o.file,other);assert.throws(()=>verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:decode(fs.readFileSync(o.file))[0].entry_sha256},attestations:[o.input]}),/Invalid ledger/);fs.unlinkSync(other);fs.renameSync(o.file,other);fs.symlinkSync(other,o.file);assert.throws(()=>verifyLedger({directory:o.directory,anchors:o.anchors,attestations:[o.input]}));}));
test('v7.176 rejects altered noncanonical JSONL and appended whitespace',()=>scenario(o=>{add(o);fs.appendFileSync(o.file,' ');assert.throws(()=>verifyLedger({directory:o.directory,anchors:o.anchors,attestations:[o.input]}));}));
test('v7.176 rollback floor advances only to an existing verified record',()=>scenario(o=>{const r=add(o);assert.equal(verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:r.head_sha256,floor_sequence:1,floor_sha256:r.head_sha256},attestations:[o.input]}).floor_sequence,1);}));
test('v7.176 storage identity and journal record cannot be rebound',()=>scenario(o=>{const r=add(o);assert.throws(()=>verifyLedger({directory:o.directory,anchors:{...o.anchors,storage_id:'other-store',head_sha256:r.head_sha256},attestations:[o.input]}),/storage_id/);}));
test('v7.176 line budget and total ledger budget are enforced',()=>scenario(o=>{add(o);const e=decode(fs.readFileSync(o.file))[0];assert.ok(Buffer.byteLength(JSON.stringify(e))<MAX_LINE);fs.appendFileSync(o.file,Buffer.alloc(16*1024*1024));assert.throws(()=>verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:e.entry_sha256},attestations:[o.input]}));}));
test('v7.176 read-only replay never clears retained lock',()=>scenario(o=>{const r=add(o);fs.writeFileSync(o.lock,'PALACO v7.176 DRAFT / HOLD / DENY\\n');const v=verifyLedger({directory:o.directory,anchors:{...o.anchors,head_sha256:r.head_sha256},attestations:[o.input]});assert.equal(v.lock_present,true);assert.equal(fs.readFileSync(o.lock,'utf8'),'PALACO v7.176 DRAFT / HOLD / DENY\\n');}));
