'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {sha}=require('./github-dependency-provenance-v7169.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest,genesisDigest,emergencyPayload,emergencyMessage,entryDigest}=require('./github-emergency-witness-v7172.cjs');
const {startState,eventPayload,messageFor,checkpointPayload,advance}=require('./github-governance-checkpoints-v7173.cjs');
const {FILE,LOCK,snapshotText,commit}=require('./github-atomic-constitutional-registry-v7174.cjs');
const {observeRecovery,witnessDigest,payloadFor,messageFor:recoveryMessage,recoveryDigest}=require('./github-constitutional-recovery-v7175.cjs');
const {append}=require('./github-recovery-custody-ledger-v7176.cjs');
const {verifyArchive,verifyLedger,replicaDigest,replicaPayload,messageFor:replicaMessage,verifyReplicas}=require('./github-recovery-replica-v7177.cjs');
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

function prepare(o){
 const t=o.input,r=append({directory:o.directory,anchors:o.anchors,attestations:[],attestationInput:t,expected_recovery_sha256:t.external_recovery_sha256});
 const archive={snapshot_bytes:fs.readFileSync(path.join(o.directory,FILE)),lock_bytes:null,payload:t.payload,witnesses:t.witnesses,signatures:t.signatures};
 const {directory,entries,payload,witnesses,signatures,...trust}=t;
 const ledger_bytes=fs.readFileSync(o.file);
 const input={ledger_bytes,archives:[archive],external_archive_trust:[trust],external_anchors:{...o.anchors,head_sha256:r.head_sha256,ledger_sha256:sha(ledger_bytes)}};
 const report=verifyLedger(input),keys=[key('replica-a'),key('replica-b')],roster=fixed(keys),challenge='9'.repeat(64);
 const replicas=keys.map((k,i)=>{const payload=replicaPayload(report,roster,i,challenge);return {input:structuredClone(input),payload,signature:crypto.sign(null,replicaMessage(payload),k.privateKey).toString('base64url')};});
 // structuredClone changes Buffer into Uint8Array; restore exact Buffer copies.
 for(const r of replicas){r.input.ledger_bytes=Buffer.from(r.input.ledger_bytes);for(const a of r.input.archives)a.snapshot_bytes=Buffer.from(a.snapshot_bytes);}
 return {archive,trust,input,report,keys,args:{replicas,external_roster:roster,external_roster_sha256:replicaDigest(roster),external_challenge:challenge,external_observations:[]}};
}
const {FILE:MIGRATION_FILE,LOCK:MIGRATION_LOCK,encodeBundle,verifyBundle,migrate,recover:recoverMigration}=require('./github-offline-migration-v7178.cjs');
const {LOCK:SOURCE_LOCK}=require('./github-recovery-custody-ledger-v7176.cjs');
function migration(fn){scenario(o=>{
 const p=prepare(o),destination_directory=fs.mkdtempSync(path.join(o.directory,'archive-')),bytes=encodeBundle(p.args);
 const trust={expected_bundle_sha256:sha(bytes),external_anchors:p.input.external_anchors,external_archive_trust:p.input.external_archive_trust,
 external_roster_sha256:p.args.external_roster_sha256,external_challenge:p.args.external_challenge,external_observations:[]};
 const a={source_directory:o.directory,destination_directory,bytes,trust};fn({...o,p,a,trust,bytes,destination_directory,target:path.join(destination_directory,MIGRATION_FILE),writerLock:path.join(destination_directory,MIGRATION_LOCK)});
 });}
test('v7.178 publishes exact archive and preserves source bytes',()=>migration(o=>{const before=fs.readFileSync(o.file),r=migrate(o.a);assert.equal(r.migration_published,true);assert.equal(r.original_replica_receipts_verified,2);assert.deepEqual(fs.readFileSync(o.target),o.bytes);assert.deepEqual(fs.readFileSync(o.file),before);assert.equal(fs.existsSync(o.writerLock),false);}));
test('v7.178 recovery remains valid after original snapshot and lock change',()=>migration(o=>{migrate(o.a);commit(o.next);fs.writeFileSync(o.lock,'changed');const r=recoverMigration(o.a);assert.equal(r.historical_attestations_verified,1);assert.equal(r.current_source_state_verified,false);assert.equal(r.current_lock_state_verified,false);}));
test('v7.178 recovery does not require the original journal',()=>migration(o=>{migrate(o.a);fs.unlinkSync(o.file);assert.equal(recoverMigration(o.a).original_replica_receipts_verified,2);}));
test('v7.178 refuses overwrite without changing original destination',()=>migration(o=>{migrate(o.a);assert.throws(()=>migrate(o.a),/already exists/);assert.deepEqual(fs.readFileSync(o.target),o.bytes);}));
test('v7.178 refuses a different source ledger',()=>migration(o=>{fs.appendFileSync(o.file,' ');assert.throws(()=>migrate(o.a),/Original ledger bytes differ/);assert.equal(fs.existsSync(o.target),false);}));
test('v7.178 refuses migration while source writer lock exists',()=>migration(o=>{fs.writeFileSync(path.join(o.directory,SOURCE_LOCK),'busy');assert.throws(()=>migrate(o.a),/Source writer lock/);assert.equal(fs.existsSync(o.target),false);}));
test('v7.178 requires separate private destination',()=>migration(o=>{assert.throws(()=>migrate({...o.a,destination_directory:o.directory}),/Separate destination/);}));
test('v7.178 existing destination writer lock remains untouched',()=>migration(o=>{fs.writeFileSync(o.writerLock,'retained');assert.throws(()=>migrate(o.a),e=>e.code==='EEXIST');assert.equal(fs.readFileSync(o.writerLock,'utf8'),'retained');}));
test('v7.178 read-only recovery reports retained migration lock',()=>migration(o=>{migrate(o.a);fs.writeFileSync(o.writerLock,'retained');const r=recoverMigration(o.a);assert.equal(r.migration_lock_present,true);assert.equal(r.lock_clearance_approved,false);assert.equal(fs.readFileSync(o.writerLock,'utf8'),'retained');}));
test('v7.178 requires independent exact bundle digest',()=>migration(o=>{assert.throws(()=>verifyBundle({bytes:o.bytes,trust:{...o.trust,expected_bundle_sha256:'0'.repeat(64)}}),/bundle digest/);}));
test('v7.178 rejects rehashed non-exact JSON and duplicate fields',()=>migration(o=>{for(const bytes of [Buffer.concat([o.bytes,Buffer.from(' ')]),Buffer.from(o.bytes.toString().replace('{"schema":','{"schema":"duplicate","schema":'))])assert.throws(()=>verifyBundle({bytes,trust:{...o.trust,expected_bundle_sha256:sha(bytes)}}),/Non-exact/);}));
test('v7.178 rejects modified original receipt even with rehashed bundle',()=>migration(o=>{const v=JSON.parse(o.bytes);v.receipts[0].signature=Buffer.alloc(64).toString('base64url');const bytes=Buffer.from(JSON.stringify(v));assert.throws(()=>verifyBundle({bytes,trust:{...o.trust,expected_bundle_sha256:sha(bytes)}}),/signature rejected/);}));
test('v7.178 requires independent original trust and challenge',()=>migration(o=>{assert.throws(()=>verifyBundle({bytes:o.bytes,trust:{...o.trust,external_challenge:'0'.repeat(64)}}),/binding mismatch/);assert.throws(()=>verifyBundle({bytes:o.bytes,trust:{...o.trust,external_archive_trust:[]}}),/count mismatch/);}));
test('v7.178 refuses archive evidence disagreement before deduplication',()=>migration(o=>{const r=o.p.args.replicas;r[1].input.archives[0].lock_bytes=Buffer.alloc(0);assert.throws(()=>encodeBundle(o.p.args),/evidence bytes differ/);}));
test('v7.178 recovery rejects symbolic or multiply linked destination',()=>migration(o=>{migrate(o.a);const other=path.join(o.destination_directory,'other');fs.linkSync(o.target,other);assert.throws(()=>recoverMigration(o.a),/Invalid or oversized/);fs.unlinkSync(other);fs.renameSync(o.target,other);fs.symlinkSync(other,o.target);assert.throws(()=>recoverMigration(o.a),/Invalid or oversized/);}));
test('v7.178 orphan staged archive never promoted',()=>migration(o=>{fs.writeFileSync(path.join(o.destination_directory,'.offline-recovery-orphan.tmp'),o.bytes);assert.throws(()=>recoverMigration(o.a),/Invalid or oversized/);assert.equal(fs.existsSync(o.target),false);}));
