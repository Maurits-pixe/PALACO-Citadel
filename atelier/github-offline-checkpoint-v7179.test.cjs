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
const {verifyRecoveryAttestation}=require('./github-constitutional-recovery-v7175.cjs');
const {body,signed,decode}=require('./github-recovery-custody-ledger-v7176.cjs');
const C=require('./github-offline-checkpoint-v7179.cjs');
function chain(fn){migration(o=>{
 const keys=[key('offline-cp-a'),key('offline-cp-b')],roster=fixed(keys),genesis=C.genesisFor(o.p.report.storage_id,roster);
 function entry(bytes,t,position,previous_sha256){
  const report=verifyBundle({bytes,trust:t}),payload=C.payloadFor({position,previous_sha256,report,roster,replica_roster_sha256:t.external_roster_sha256,challenge:t.external_challenge});
  return {bundle_base64:bytes.toString('base64'),payload,signatures:sign(keys,C.messageFor(payload))};
 }
 const e1=entry(o.bytes,o.trust,1,genesis),h1=C.entryDigest(e1);
 const trust1={external_bundle_trust:[o.trust],external_roster:roster,pins:{storage_id:o.p.report.storage_id,genesis_sha256:genesis,head_sha256:h1,floor_position:1,floor_sha256:h1,checkpoint_roster_sha256:C.rosterDigest(roster)},external_observations:[]};
 // Create a second signed observation after live source advances. Build offline ledger
 // continuation without invoking the obsolete v7.176 live-history append.
 commit(o.next);
 const t=attested(o.next,'store-001','recovery-002',o.keys),att=verifyRecoveryAttestation(t);
 const ledger=o.p.input.ledger_bytes,old=decode(ledger)[0];
 const next=signed(body({storage_id:'store-001',sequence:2,previous_sha256:old.entry_sha256,attestation:att}));
 const ledger_bytes=Buffer.concat([ledger,Buffer.from(JSON.stringify(next)+'\n')]);
 const archive={snapshot_bytes:fs.readFileSync(path.join(o.directory,FILE)),lock_bytes:null,payload:t.payload,witnesses:t.witnesses,signatures:t.signatures};
 const {directory,entries,payload,witnesses,signatures,...archiveTrust}=t;
 const input={ledger_bytes,archives:[...o.p.input.archives,archive],external_archive_trust:[...o.p.input.external_archive_trust,archiveTrust],
 external_anchors:{...o.p.input.external_anchors,head_sha256:next.entry_sha256,ledger_sha256:sha(ledger_bytes)}};
 const report=verifyLedger(input),challenge='8'.repeat(64),replicas=o.p.keys.map((k,i)=>{const payload=replicaPayload(report,o.p.args.external_roster,i,challenge);return {input,payload,signature:crypto.sign(null,replicaMessage(payload),k.privateKey).toString('base64url')};});
 const bytes=encodeBundle({replicas,external_roster:o.p.args.external_roster}),t2={...o.trust,expected_bundle_sha256:sha(bytes),external_anchors:input.external_anchors,external_archive_trust:input.external_archive_trust,external_challenge:challenge};
 const e2=entry(bytes,t2,2,h1),h2=C.entryDigest(e2),trust2={...trust1,external_bundle_trust:[o.trust,t2],pins:{...trust1.pins,head_sha256:h2}};
 fn({o,keys,roster,e1,e2,trust1,trust2,dest:o.destination_directory});
 });}
test('v7.179 verifies two successive archives after actual source advances',()=>chain(x=>{const r=C.verifyHistory({...x.trust2,entries:[x.e1,x.e2]});assert.equal(r.ledger_sequence,2);assert.equal(r.checkpoint_signatures_verified,4);assert.equal(r.authorization,'DENY');}));
test('v7.179 publishes two immutable segments and recovers without source ledger',()=>chain(x=>{C.append({directory:x.dest,entry:x.e1,trust:x.trust1});const f=path.join(x.dest,'checkpoint-0001.json'),old=fs.readFileSync(f);C.append({directory:x.dest,entry:x.e2,trust:x.trust2,previous_trust:x.trust1});assert.deepEqual(fs.readFileSync(f),old);fs.unlinkSync(x.o.file);assert.equal(C.recover({directory:x.dest,trust:x.trust2}).position,2);}));
test('v7.179 refuses rollback to stale head and rejects wrong floor',()=>chain(x=>{assert.throws(()=>C.verifyHistory({...x.trust2,entries:[x.e1,x.e2],pins:{...x.trust2.pins,head_sha256:x.trust1.pins.head_sha256}}),/head mismatch/);assert.throws(()=>C.verifyHistory({...x.trust2,entries:[x.e1,x.e2],pins:{...x.trust2.pins,floor_sha256:'0'.repeat(64)}}),/floor mismatch/);}));
test('v7.179 rejects missing and forged checkpoint signatures',()=>chain(x=>{for(const signatures of [[],[x.e2.signatures[0],{...x.e2.signatures[1],signature:Buffer.alloc(64).toString('base64url')}]])assert.throws(()=>C.verifyHistory({...x.trust2,entries:[x.e1,{...x.e2,signatures}]}),/signature/i);}));
test('v7.179 rejects mismatched previous checkpoint and reordered segments',()=>chain(x=>{assert.throws(()=>C.verifyHistory({...x.trust2,entries:[x.e2,x.e1]}));assert.throws(()=>C.verifyHistory({...x.trust2,entries:[x.e1,{...x.e2,payload:{...x.e2.payload,previous_sha256:'0'.repeat(64)}}]}),/payload mismatch/);}));
test('v7.179 refuses repeated replica challenge even with original valid archive',()=>chain(x=>{assert.throws(()=>C.verifyHistory({...x.trust2,external_bundle_trust:[x.o.trust,x.o.trust],entries:[x.e1,x.e1]}),/challenge replay/);}));
test('v7.179 independently supplied conflicting observation refused',()=>chain(x=>{assert.throws(()=>C.verifyHistory({...x.trust2,entries:[x.e1,x.e2],external_observations:[{position:2,head_sha256:'0'.repeat(64)}]}),/Conflicting/);}));
test('v7.179 checkpoint witnesses must not reuse historical replica key',()=>chain(x=>{const roster=fixed([x.keys[0],x.o.p.keys[0]]),genesis=C.genesisFor('store-001',roster);assert.throws(()=>C.verifyHistory({...x.trust1,entries:[x.e1],external_roster:roster,pins:{...x.trust1.pins,genesis_sha256:genesis,checkpoint_roster_sha256:C.rosterDigest(roster)}}),/overlaps/);}));
test('v7.179 failed append retains lock and original segment',()=>chain(x=>{C.append({directory:x.dest,entry:x.e1,trust:x.trust1});const f=path.join(x.dest,'checkpoint-0001.json'),old=fs.readFileSync(f);assert.throws(()=>C.append({directory:x.dest,entry:x.e2,trust:x.trust2}),/previous anchors/);assert.deepEqual(fs.readFileSync(f),old);assert.equal(C.recover({directory:x.dest,trust:x.trust1}).writer_lock_present,true);assert.throws(()=>C.append({directory:x.dest,entry:x.e2,trust:x.trust2,previous_trust:x.trust1}),e=>e.code==='EEXIST');}));
test('v7.179 read-only recovery rejects missing segment and altered bytes',()=>chain(x=>{C.append({directory:x.dest,entry:x.e1,trust:x.trust1});const f=path.join(x.dest,'checkpoint-0001.json');fs.appendFileSync(f,' ');assert.throws(()=>C.recover({directory:x.dest,trust:x.trust1}),/Non-exact/);fs.renameSync(f,path.join(x.dest,'checkpoint-0002.json'));assert.throws(()=>C.recover({directory:x.dest,trust:x.trust1}),/Missing or unexpected/);}));
test('v7.179 wrong external historical trust prevents continuation',()=>chain(x=>{const t={...x.trust2,external_bundle_trust:[x.o.trust,{...x.trust2.external_bundle_trust[1],external_archive_trust:[]}]};assert.throws(()=>C.verifyHistory({...t,entries:[x.e1,x.e2]}),/count mismatch/);}));
