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
const G=require('./github-archive-group-v7180.cjs');
const {rosterDigest:fullDigest}=require('./github-runtime-roster-v7171.cjs');
function groups(fn){chain(x=>{
 const [a,b]=x.keys,c=key('offline-cp-c'),r1={revision:1,members:[a.member,b.member]},r2={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const genesis=G.genesisFor('store-001',r1);
 function group(entries,trust,roster,previous_roster,position,previous_sha256,outgoing,incoming){
  const report=C.verifyHistory({...trust,entries}),payload=G.payloadFor({position,previous_sha256,previous_roster,roster,report,entries});
  return {entries,roster,payload,outgoing_signatures:outgoing?sign(outgoing,G.messageFor('outgoing',payload)):[],incoming_signatures:sign(incoming,G.messageFor('incoming',payload))};
 }
 const g1=group([x.e1],x.trust1,r1,null,1,genesis,null,[a,b]),h1=G.entryDigest(g1);
 const t=x.trust2.external_bundle_trust[1],bytes=Buffer.from(x.e2.bundle_base64,'base64'),report=verifyBundle({bytes,trust:t}),nextRoster=fixed([b,c]),g2gen=C.genesisFor('store-001',nextRoster);
 const payload=C.payloadFor({position:1,previous_sha256:g2gen,report,roster:nextRoster,replica_roster_sha256:t.external_roster_sha256,challenge:t.external_challenge});
 const e={bundle_base64:x.e2.bundle_base64,payload,signatures:sign([b,c],C.messageFor(payload))},h=C.entryDigest(e);
 const t2={external_bundle_trust:[t],external_roster:nextRoster,pins:{storage_id:'store-001',genesis_sha256:g2gen,head_sha256:h,floor_position:1,floor_sha256:h,checkpoint_roster_sha256:C.rosterDigest(nextRoster)},external_observations:[]};
 const g2=group([e],t2,r2,r1,2,h1,[a,b],[b,c]);
 const trust={groups:[g1,g2],external_group_trust:[x.trust1,t2],pins:{storage_id:'store-001',genesis_sha256:genesis,head_sha256:G.entryDigest(g2),floor_group:1,floor_sha256:h1,initial_roster_sha256:fullDigest(r1)},external_observations:[]};
 fn({x,a,b,c,r1,r2,g1,g2,trust,t2});
 });}
const E=require('./github-durable-archive-group-v7181.cjs');
function emergencyGroups(fn){groups(z=>{
 const authorities=[key('authority-a'),key('authority-b')],authority=fixed(authorities),genesis=E.emergencyGenesis('store-001',z.r1,authority);
 const p1={...z.g1.payload,previous_sha256:genesis},g1={...z.g1,payload:p1,incoming_signatures:sign([z.a,z.b],E.messageFor('incoming',p1))};
 const a={kind:'REGULAR',group:g1,emergency:null},h1=E.recordDigest(a);
 const p2={...z.g2.payload,previous_sha256:h1},g2={...z.g2,payload:p2,outgoing_signatures:[],incoming_signatures:[]};
 const incident={id:'lost-cp-a',evidence_sha256:'a'.repeat(64),reason:'KEY_LOSS',affected_ids:['offline-cp-a']};
 const payload=E.emergencyPayload({handoff:p2,previous_roster:z.r1,roster:z.r2,incident,authority});
 const b={kind:'EMERGENCY',group:g2,emergency:{payload,authority_signatures:sign(authorities,E.emergencyMessage('authority',payload)),incoming_signatures:sign([z.b,z.c],E.emergencyMessage('incoming',payload))}};
 const t1={external_group_trust:[z.x.trust1],external_authority:authority,external_incidents:[],external_observations:[],pins:{...z.trust.pins,genesis_sha256:genesis,head_sha256:h1,floor_sha256:h1,authority_sha256:governanceDigest(authority)}};
 const t2={...t1,external_group_trust:z.trust.external_group_trust,external_incidents:[{id:incident.id,evidence_sha256:incident.evidence_sha256}],pins:{...t1.pins,head_sha256:E.recordDigest(b)}};
 fn({...z,a,b,t1,t2,authority,authorities,incident,dest:z.x.dest});
 });}
const H=require('./github-genesis-handoff-v7182.cjs');
function handoff(fn){emergencyGroups(x=>{
 const p2=x.b.group.payload,g2={...x.b.group,outgoing_signatures:[]};
 // x.a and x.b are records in this fixture; original checkpoint keys are x.x.keys.
 const [a,b]=x.x.keys,c=x.c;
 g2.outgoing_signatures=sign([a,b],E.messageFor('outgoing',p2));g2.incoming_signatures=sign([b,c],E.messageFor('incoming',p2));
 const record={kind:'REGULAR',group:g2,emergency:null},migrated={...x.t2,groups:[x.a,record],external_incidents:[],pins:{...x.t2.pins,head_sha256:E.recordDigest(record)}};
 const legacy=x.trust,external_migration_id='migration-001',p=H.migrationPayload({legacy,migrated,migration_id:external_migration_id});
 const receipt={payload:p,checkpoint_signatures:sign([b,c],H.messageFor('migration-checkpoint',p)),authority_signatures:sign(x.authorities,H.messageFor('migration-authority',p))};
 const mi={legacy,migrated,receipt,external_migration_id,external_migration_sha256:H.migrationDigest(receipt)},m=H.verifyMigration(mi);
 const [u,v]=x.authorities,w=key('authority-c'),genesis={revision:1,members:[u.member,v.member]},next={revision:2,members:[{...u.member,revoked:true},v.member,w.member]},g=H.authorityGenesis(m,genesis);
 const payload=H.successionPayload({migration:m,previous_sha256:g,previous:genesis,roster:next});
 const e={payload,outgoing_signatures:sign([u,v],H.messageFor('authority-outgoing',payload)),incoming_signatures:sign([v,w],H.messageFor('authority-incoming',payload)),checkpoint_signatures:sign([b,c],H.messageFor('authority-checkpoint',payload))};
 const ai={migration_input:mi,genesis,entries:[e],pins:{genesis_sha256:g,head_sha256:H.successionDigest(e),floor_revision:2,floor_sha256:H.successionDigest(e)},external_observations:[]};
 fn({x,mi,m,ai,e,u,v,w,next});
 });}
const B=require('./github-authority-emergency-v7183.cjs');
function successor(fn){handoff(z=>{
 const x=z.x.x,o=x.o,previous=z.mi.migrated.groups.at(-1).group.roster,b=x.keys[1],c=z.x.c,d=key('offline-cp-d');
 const roster={revision:3,members:[...previous.members.map(m=>m.id===b.member.id?{...m,revoked:true}:m),d.member]};
 const priorBundle=JSON.parse(Buffer.from(x.e2.bundle_base64,'base64').toString('utf8')),priorTrust=x.trust2.external_bundle_trust[1];
 const t=attested(o.next,'store-001','recovery-003',o.keys),att=verifyRecoveryAttestation(t);
 const ledger=Buffer.from(priorBundle.evidence.ledger_base64,'base64'),old=decode(ledger).at(-1);
 const next=signed(body({storage_id:'store-001',sequence:3,previous_sha256:old.entry_sha256,attestation:att}));
 const ledger_bytes=Buffer.concat([ledger,Buffer.from(JSON.stringify(next)+'\n')]);
 const archives=priorBundle.evidence.archives.map(a=>({snapshot_bytes:Buffer.from(a.snapshot_base64,'base64'),lock_bytes:a.lock_base64===null?null:Buffer.from(a.lock_base64,'base64'),payload:a.payload,witnesses:a.witnesses,signatures:a.signatures}));
 archives.push({snapshot_bytes:fs.readFileSync(path.join(o.directory,FILE)),lock_bytes:null,payload:t.payload,witnesses:t.witnesses,signatures:t.signatures});
 const {directory,entries,payload:wPayload,witnesses,signatures,...archiveTrust}=t;
 const input={ledger_bytes,archives,external_archive_trust:[...priorTrust.external_archive_trust,archiveTrust],external_anchors:{...priorTrust.external_anchors,head_sha256:next.entry_sha256,ledger_sha256:sha(ledger_bytes)}};
 const report=verifyLedger(input),challenge='7'.repeat(64),replicas=o.p.keys.map((k,i)=>{const payload=replicaPayload(report,o.p.args.external_roster,i,challenge);return {input,payload,signature:crypto.sign(null,replicaMessage(payload),k.privateKey).toString('base64url')};});
 const bytes=encodeBundle({replicas,external_roster:o.p.args.external_roster}),bt={...priorTrust,expected_bundle_sha256:sha(bytes),external_anchors:input.external_anchors,external_archive_trust:input.external_archive_trust,external_challenge:challenge};
 const pair=fixed([c,d]),gen=C.genesisFor('store-001',pair),p=C.payloadFor({position:1,previous_sha256:gen,report:verifyBundle({bytes,trust:bt}),roster:pair,replica_roster_sha256:bt.external_roster_sha256,challenge});
 const e={bundle_base64:bytes.toString('base64'),payload:p,signatures:sign([c,d],C.messageFor(p))},head=C.entryDigest(e);
 const group={entries:[e],roster},group_trust={external_bundle_trust:[bt],external_roster:pair,pins:{storage_id:'store-001',genesis_sha256:gen,head_sha256:head,floor_position:1,floor_sha256:head,checkpoint_roster_sha256:C.rosterDigest(pair)},external_observations:[]};
 const incident={id:'lost-cp-b',evidence_sha256:'b'.repeat(64),reason:'KEY_LOSS',affected_ids:[b.member.id]};
 const a={authority_history:z.ai,external_authority_head_sha256:z.ai.pins.head_sha256,group,group_trust,incident,external_incident:{id:incident.id,evidence_sha256:incident.evidence_sha256},spent_ids:[],external_observations:[]};
 const payload=B.payloadFor(a),receipt={payload,authority_signatures:sign([z.v,z.w],B.messageFor('authority',payload)),incoming_signatures:sign([c,d],B.messageFor('incoming',payload))};
 fn({z,c,d,a:{...a,receipt,external_receipt_sha256:B.receiptDigest(receipt)},receipt});
 });}
const L=require('./github-authority-event-ledger-v7184.cjs');
function eventChain(fn){successor(x=>{
 const z=x.z,genesis=z.ai.genesis,migration_input=z.mi,g=L.genesisFor(migration_input,genesis);
 const h0={migration_input,genesis,events:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_emergency_trust:[],external_observations:[]};
 function next(h,change,emergency_trust,signers){
  const payload=L.proposal({history:h,change,emergency_trust});
  const roles=change.kind==='AUTHORITY'?{outgoing:'authority-outgoing',incoming:'authority-incoming',checkpoint:'checkpoint'}:{authority:'emergency-authority',incoming:'emergency-incoming'};
  const signatures=Object.fromEntries(Object.entries(roles).map(([k,role])=>[k,sign(signers[k],L.messageFor(role,payload))]));
  const e={change,payload,signatures},head=L.entryDigest(e),events=[...h.events,e];
  return {e,h:{...h,events,pins:{...h.pins,head_sha256:head,floor_position:events.length,floor_sha256:head},external_emergency_trust:emergency_trust?[...h.external_emergency_trust,emergency_trust]:h.external_emergency_trust}};
 }
 const cpB=z.x.x.keys[1],cpC=x.c,cpD=x.d;
 const {e:e1,h:h1}=next(h0,{kind:'AUTHORITY',roster:z.next},undefined,{outgoing:[z.u,z.v],incoming:[z.v,z.w],checkpoint:[cpB,cpC]});
 const et={group_trust:x.a.group_trust,incident_anchor:x.a.external_incident};
 const {e:e2,h:h2}=next(h1,{kind:'EMERGENCY',group:x.a.group,incident:x.a.incident},et,{authority:[z.v,z.w],incoming:[cpC,cpD]});
 const q=key('authority-d'),r3={revision:3,members:[...z.next.members.map(m=>m.id===z.v.member.id?{...m,revoked:true}:m),q.member]};
 const {e:e3,h:h3}=next(h2,{kind:'AUTHORITY',roster:r3},undefined,{outgoing:[z.v,z.w],incoming:[z.w,q],checkpoint:[cpC,cpD]});
 fn({x,z,cpB,cpC,cpD,e1,e2,e3,h0,h1,h2,h3,et,dest:z.x.dest});
 });}
const I=require('./github-independent-event-checkpoints-v7185.cjs');
function receipts(fn){eventChain(o=>{
 const keys=[key('independent-a'),key('independent-b')],roster=fixed(keys),g=I.genesisFor(o.h0.pins.genesis_sha256,roster);
 const t0={history:o.h0,roster,receipts:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g,witness_roster_sha256:C.rosterDigest(roster)},external_observations:[]};
 function next(t,history){const payload=I.proposal({history,roster,position:history.events.length,previous_sha256:t.pins.head_sha256}),r={payload,signatures:sign(keys,I.messageFor(payload))},head=I.receiptDigest(r);
 return {r,t:{...t,history,receipts:[...t.receipts,r],pins:{...t.pins,head_sha256:head,floor_position:history.events.length,floor_sha256:head}}};}
 const {r:r1,t:t1}=next(t0,o.h1),{r:r2,t:t2}=next(t1,o.h2),{r:r3,t:t3}=next(t2,o.h3);
 fn({...o,keys,roster,t0,t1,t2,t3,r1,r2,r3});
 });}
const P=require('./github-witness-publication-v7186.cjs');
function publication(fn){receipts(o=>{
 const publishers=[key('publisher-a'),key('publisher-b')],pub=fixed(publishers),g=P.genesisFor(o.t1,pub);
 const t0={base:o.t1,history:o.h3,publishers:pub,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g,publisher_roster_sha256:C.rosterDigest(pub)},external_challenges:[],external_observations:[]};
 const [a,b]=o.keys,c=key('independent-c'),roster={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 function next(t,change,keys,challenge){const payload=P.proposal({input:t,change});
  const signatures=change.kind==='ROTATION'?{outgoing:sign(keys[0],P.messageFor('outgoing',payload)),incoming:sign(keys[1],P.messageFor('incoming',payload))}:{checkpoint:sign(keys,P.messageFor('checkpoint',payload))};
  const p=P.publicationPayload({payload,signatures,publishers:pub,challenge}),publication={payload:p,signatures:sign(publishers,P.messageFor('publisher',p))};
  const r={change,payload,signatures,publication},head=P.recordDigest(r),records=[...t.records,r];
  return {r,t:{...t,records,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const {r:r1,t:t1}=next(t0,{kind:'ROTATION',roster},[[a,b],[b,c]],'1'.repeat(64));
 const {r:r2,t:t2}=next(t1,{kind:'CHECKPOINT'},[b,c],'2'.repeat(64));
 const {r:r3,t:t3}=next(t2,{kind:'CHECKPOINT'},[b,c],'3'.repeat(64));
 fn({o,a,b,c,publishers,pub,roster,t0,t1,t2,t3,r1,r2,r3});
 });}
const D=require('./github-durable-publisher-v7187.cjs');
function succession(fn){publication(x=>{
 const base={...x.t2,history:x.o.h2},g=D.genesisFor(base),[a,b]=x.publishers,c=key('publisher-c');
 const roster={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const t0={base,history:x.o.h2,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_observations:[]};
 function next(t,history,change,challenge,roles){
  const input={...t,history},payload=D.proposal({input,change,challenge});
  const signatures=Object.fromEntries(Object.entries(roles).map(([k,[role,keys]])=>[k,sign(keys,D.messageFor(role,payload))]));
  const r={change,payload,signatures},head=D.recordDigest(r),records=[...t.records,r];
  return {r,t:{...input,records,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const {r:r1,t:t1}=next(t0,x.o.h2,{kind:'PUBLISHER_ROTATION',roster},'4'.repeat(64),{outgoing:['publisher-outgoing',[a,b]],incoming:['publisher-incoming',[b,c]],witness:['witness-consent',[x.b,x.c]]});
 const {r:r2,t:t2}=next(t1,x.o.h3,{kind:'CHECKPOINT'},'5'.repeat(64),{checkpoint:['checkpoint',[x.b,x.c]],publisher:['publisher',[b,c]]});
 fn({x,a,b,c,roster,t0,t1,t2,r1,r2,dest:x.o.dest});
 });}
const R=require('./github-emergency-publisher-v7188.cjs');
function recovery(fn){succession(o=>{
 const base=o.t1,recoveryKeys=[key('recovery-publisher-a'),key('recovery-publisher-b')],recovery=fixed(recoveryKeys),g=R.genesisFor(base,recovery);
 const t0={base,history:o.x.o.h2,recovery,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g,recovery_roster_sha256:governanceDigest(recovery)},external_challenges:[],external_incidents:[],external_observations:[]};
 const d=key('publisher-d'),roster={revision:3,members:[...o.roster.members.map(m=>m.id===o.b.member.id?{...m,revoked:true}:m),d.member]};
 const incident={id:'lost-publisher-b',reason:'KEY_LOSS',evidence_sha256:'a'.repeat(64),affected_ids:[o.b.member.id]};
 function next(t,history,change,challenge,roles){
 const input={...t,history},payload=R.proposal({input,change,challenge});
 const signatures=Object.fromEntries(Object.entries(roles).map(([k,[role,keys]])=>[k,sign(keys,R.messageFor(role,payload))]));
 const r={change,payload,signatures},head=R.recordDigest(r),records=[...t.records,r];
 const external_incidents=change.incident?[...t.external_incidents,{id:change.incident.id,evidence_sha256:change.incident.evidence_sha256}]:t.external_incidents;
 return {r,t:{...input,records,external_incidents,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const {r:r1,t:t1}=next(t0,o.x.o.h2,{kind:'EMERGENCY_PUBLISHER',roster,incident},'6'.repeat(64),{recovery:['recovery',recoveryKeys],incoming:['emergency-incoming',[o.c,d]],witness:['emergency-witness',[o.x.b,o.x.c]]});
 const {r:r2,t:t2}=next(t1,o.x.o.h3,{kind:'CHECKPOINT'},'7'.repeat(64),{checkpoint:['checkpoint',[o.x.b,o.x.c]],publisher:['publisher',[o.c,d]]});
 fn({o,d,roster,incident,recoveryKeys,recovery,t0,t1,t2,r1,r2,dest:o.dest});
 });}
const K=require('./github-recovery-authority-custody-v7189.cjs');
function custody(fn){recovery(x=>{
 const base=x.t1,ck=[key('custody-a'),key('custody-b')],custodians=fixed(ck),g=K.genesisFor(base,custodians);
 const [a,b]=x.recoveryKeys,c=key('recovery-publisher-c'),roster={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const t0={base,history:x.o.x.o.h2,custodians,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g,custodian_roster_sha256:C.rosterDigest(custodians)},external_challenges:[],external_incidents:[],external_observations:[]};
 function next(t,history,change,challenge,roles){
 const input={...t,history},payload=K.proposal({input,change,challenge}),signatures=Object.fromEntries(Object.entries(roles).map(([k,[role,keys]])=>[k,sign(keys,K.messageFor(role,payload))]));
 const cp=K.custodyPayload({payload,signatures}),r={change,payload,signatures,custody:{payload:cp,signatures:sign(ck,K.messageFor('custody',cp))}},head=K.recordDigest(r),records=[...t.records,r];
 const external_incidents=change.incident?[...t.external_incidents,{id:change.incident.id,evidence_sha256:change.incident.evidence_sha256}]:t.external_incidents;
 return {r,t:{...input,records,external_incidents,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};}
 const witness=[x.o.x.b,x.o.x.c],pub=[x.o.c,x.d];
 const {r:r1,t:t1}=next(t0,t0.history,{kind:'RECOVERY_ROTATION',roster},'8'.repeat(64),{outgoing:['recovery-outgoing',[a,b]],incoming:['recovery-incoming',[b,c]],witness:['witness-consent',witness],publisher:['publisher-consent',pub]});
 const e=key('publisher-e'),pr={revision:4,members:[...x.roster.members.map(m=>m.id===x.o.c.member.id?{...m,revoked:true}:m),e.member]};
 const incident={id:'lost-publisher-c',reason:'KEY_LOSS',evidence_sha256:'b'.repeat(64),affected_ids:['publisher-c']};
 const {r:r2,t:t2}=next(t1,t0.history,{kind:'EMERGENCY_PUBLISHER',roster:pr,incident},'9'.repeat(64),{recovery:['emergency-recovery',[b,c]],incoming:['emergency-incoming',[x.d,e]],witness:['emergency-witness',witness]});
 const {r:r3,t:t3}=next(t2,x.o.x.o.h3,{kind:'CHECKPOINT'},'a'.repeat(64),{checkpoint:['checkpoint',witness],publisher:['publisher',[x.d,e]]});
 fn({x,a,b,c,ck,custodians,roster,t0,t1,t2,t3,r1,r2,r3,incident,dest:x.dest});
 });}
const U=require('./github-unified-custody-v7190.cjs');
function unified(fn){custody(o=>{
 const base=o.t1,g=U.genesisFor(base),x=o.x;
 const w0=[x.o.x.b,x.o.x.c],p0=[x.o.c,x.d],r0=[o.b,o.c],c0=o.ck;
 const init={witness:w0,publisher:p0,recovery:r0,custody:c0},keys={...init};
 const rosters={witness:x.o.x.roster,publisher:x.roster,recovery:o.roster,custody:{revision:1,members:c0.map(k=>k.member)}};
 const t0={base,history:base.history,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_incidents:[],external_observations:[]};
 const steps=[],changes=[],newKeys={witness:key('independent-d'),publisher:key('publisher-e'),recovery:key('recovery-publisher-d'),custody:key('custody-c')};
 function next(t,history,change,challenge,nextKeys){
  const input={...t,history},p=U.proposal({input,change,challenge}),payload=p.payload;
  const signatures=Object.fromEntries(p.required_roles.map(role=>{const k=role.startsWith('incoming-')?nextKeys[role.slice(9)]:role.startsWith('outgoing-')?keys[role.slice(9)]:role.startsWith('consent-')?keys[role.slice(8)]:keys[role.slice(11)];return [role,sign(k,U.messageFor(role,payload))];}));
  const ap=U.anchorPayload({payload,signatures}),r={change,payload,signatures,anchor:{payload:ap,signatures:sign(nextKeys.custody,U.messageFor('custody-anchor',ap))}},head=U.recordDigest(r),records=[...t.records,r];
  return {r,t:{...input,records,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 let t=t0;
 for(const [i,role] of U.ROLES.entries()){
  const old=rosters[role],revoked=keys[role][0].member.id,roster={revision:old.revision+1,members:[...old.members.map(m=>m.id===revoked?{...m,revoked:true}:m),newKeys[role].member]};
  const change={kind:'ROTATE',role,roster},nextKeys={...keys,[role]:[keys[role][1],newKeys[role]]};
  const step=next(t,t.history,change,(i+11).toString(16).repeat(64),nextKeys);steps.push(step);changes.push(change);t=step.t;keys[role]=nextKeys[role];rosters[role]=roster;
 }
 const last=next(t,x.o.x.o.h3,{kind:'CHECKPOINT'},'f'.repeat(64),keys);steps.push(last);
 fn({o,t0,steps,last,keys,init,changes,newKeys,rosters,dest:o.dest});
 });}
const M=require('./github-unified-emergency-v7191.cjs');
function matrix(role,fn){unified(z=>{
 const base=z.steps[3].t,g=M.genesisFor(base),keys={...z.keys},rosters={...z.rosters};
 const t0={base,history:base.history,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_incidents:[],external_observations:[]};
 function replacement(k,newKey,kind,incidentId){
  const old=rosters[k],revoked=keys[k][0].member.id,roster={revision:old.revision+1,members:[...old.members.map(m=>m.id===revoked?{...m,revoked:true}:m),newKey.member].sort((a,b)=>a.id<b.id?-1:1)};
  const change={kind,role:k,roster};
  if(kind==='EMERGENCY')change.incident={id:incidentId,evidence_sha256:'9'.repeat(64),reason:'KEY_LOSS',affected_ids:[revoked]};
  return {change,nextKeys:{...keys,[k]:[keys[k][1],newKey]}};
 }
 function next(t,history,change,challenge,nextKeys){
  const input={...t,history},p=M.proposal({input,change,challenge}),payload=p.payload;
  const signatures=Object.fromEntries(p.required_roles.map(r=>{
   const k=r.startsWith('emergency-incoming-')?nextKeys[r.slice(19)]:r.startsWith('emergency-consent-')?keys[r.slice(18)]:r.startsWith('incoming-')?nextKeys[r.slice(9)]:r.startsWith('outgoing-')?keys[r.slice(9)]:r.startsWith('consent-')?keys[r.slice(8)]:keys[r.slice(11)];
   return [r,sign(k,M.messageFor(r,payload))];
  }));
  const ap=M.anchorPayload({payload,signatures}),r={change,payload,signatures,anchor:{payload:ap,signatures:sign(nextKeys.custody,M.messageFor('custody-anchor',ap))}},head=M.recordDigest(r),records=[...t.records,r];
  const external_incidents=change.incident?[...t.external_incidents,{id:change.incident.id,evidence_sha256:change.incident.evidence_sha256}]:t.external_incidents;
  return {r,t:{...input,records,external_incidents,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const first=replacement(role,key('zz-'+role+'-one'),'EMERGENCY','incident-'+role+'-one'),oldKeys={...keys};
 const s1=next(t0,t0.history,first.change,'0'.repeat(64),first.nextKeys);keys[role]=first.nextKeys[role];rosters[role]=first.change.roster;
 const s2=next(s1.t,z.last.t.history,{kind:'CHECKPOINT'},'f'.repeat(64),keys);
 fn({z,t0,s1,s2,first,oldKeys,keys,rosters,replacement,next,role,dest:z.dest});
 });}
const Q=require('./github-requalification-v7192.cjs');
function rehabilitation(fn){matrix('publisher',x=>{
 const base=x.s1.t,reviewKeys=[key('reviewer-a'),key('reviewer-b')],reviewers=fixed(reviewKeys),g=Q.genesisFor(base,reviewers);
 const t0={base,history:base.history,reviewers,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g,reviewer_roster_sha256:governanceDigest(reviewers)},external_challenges:[],external_incidents:[],external_reviews:[],external_observations:[]};
 const review={id:'review-publisher-one',evidence_sha256:'e'.repeat(64),incident_id:x.first.change.incident.id,recovery_record_sha256:M.recordDigest(x.s1.r),roster_sha256:fullDigest(x.first.change.roster)};
 const change={kind:'REQUALIFY',role:'publisher',review};
 function next(t,history,change,challenge,nextKeys){
  const input={...t,history},p=Q.proposal({input,change,challenge}),payload=p.payload;
  const signatures=Object.fromEntries(p.required_roles.map(r=>{
   const k=r==='independent-review'?reviewKeys:r.startsWith('requalify-possession-')?x.keys[r.slice(21)]:r.startsWith('requalify-consent-')?x.keys[r.slice(18)]:r.startsWith('emergency-incoming-')?nextKeys[r.slice(19)]:r.startsWith('emergency-consent-')?x.keys[r.slice(18)]:x.keys[r.slice(11)];
   return [r,sign(k,Q.messageFor(r,payload))];
  }));
  const ap=Q.anchorPayload({payload,signatures}),r={change,payload,signatures,anchor:{payload:ap,signatures:sign(nextKeys.custody,Q.messageFor('custody-anchor',ap))}},head=Q.recordDigest(r),records=[...t.records,r];
  const external_incidents=change.incident?[...t.external_incidents,{id:change.incident.id,evidence_sha256:change.incident.evidence_sha256}]:t.external_incidents;
  const external_reviews=change.review?[...t.external_reviews,{id:change.review.id,evidence_sha256:change.review.evidence_sha256}]:t.external_reviews;
  return {r,t:{...input,records,external_incidents,external_reviews,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const s1=next(t0,t0.history,change,'a'.repeat(64),x.keys);
 const w=x.replacement('witness',key('zz-witness-two'),'EMERGENCY','incident-witness-two');
 const s2=next(s1.t,t0.history,w.change,'f'.repeat(64),w.nextKeys);
 fn({x,t0,s1,s2,w,review,change,reviewKeys,reviewers,dest:x.dest});
 });}
const S=require('./github-reviewer-succession-v7193.cjs');
function reviewerSuccession(fn){rehabilitation(o=>{
 const base=o.s1.t,g=S.genesisFor(base),[a,b]=o.reviewKeys,c=key('reviewer-c'),roster={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const keys={...o.x.keys},reviewerKeys=[b,c],t0={base,history:base.history,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g,reviewer_roster_sha256:fullDigest({revision:1,members:[a.member,b.member]})},external_challenges:[],external_incidents:[],external_reviews:[],external_observations:[]};
 function next(t,change,challenge,nextKeys){
  const p=S.proposal({input:t,change,challenge}),payload=p.payload;
  const signatures=Object.fromEntries(p.required_roles.map(r=>{
   const k=r==='reviewer-outgoing'?[a,b]:r==='reviewer-incoming'||r==='independent-review'?reviewerKeys:r.startsWith('reviewer-consent-')?keys[r.slice(17)]:r.startsWith('requalify-possession-')?keys[r.slice(21)]:r.startsWith('requalify-consent-')?keys[r.slice(18)]:r.startsWith('emergency-incoming-')?nextKeys[r.slice(19)]:keys[r.slice(18)];
   return [r,sign(k,S.messageFor(r,payload))];
  }));
  const ap=S.anchorPayload({payload,signatures}),r={change,payload,signatures,anchor:{payload:ap,signatures:sign(nextKeys.custody,S.messageFor('custody-anchor',ap))}},head=S.recordDigest(r),records=[...t.records,r];
  const external_incidents=change.incident?[...t.external_incidents,{id:change.incident.id,evidence_sha256:change.incident.evidence_sha256}]:t.external_incidents;
  const external_reviews=change.review?[...t.external_reviews,{id:change.review.id,evidence_sha256:change.review.evidence_sha256}]:t.external_reviews;
  return {r,t:{...t,records,external_incidents,external_reviews,external_challenges:[...t.external_challenges,challenge],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const s1=next(t0,{kind:'REVIEWER_ROTATION',roster},'1a'.repeat(32),keys);
 const s2=next(s1.t,o.w.change,'2a'.repeat(32),o.w.nextKeys);keys.witness=o.w.nextKeys.witness;
 const review={id:'review-witness-two',evidence_sha256:'d'.repeat(64),incident_id:o.w.change.incident.id,recovery_record_sha256:S.recordDigest(s2.r),roster_sha256:fullDigest(o.w.change.roster)};
 const s3=next(s2.t,{kind:'REQUALIFY',role:'witness',review},'3a'.repeat(32),keys);
 fn({o,a,b,c,roster,t0,s1,s2,s3,review,keys,dest:o.dest});
 });}
const E94=require('./github-reviewer-emergency-v7194.cjs');
function emergency94(fn){reviewerSuccession(x=>{
 const base=x.s1.t,rootKeys=[key('trust-root-a'),key('trust-root-b')],roots=fixed(rootKeys),d=key('reviewer-d');
 const next_reviewers={revision:3,members:[...x.roster.members.map(m=>m.id===x.b.member.id?{...m,revoked:true}:m),d.member]};
 const incident={id:'lost-reviewer-b',evidence_sha256:'e'.repeat(64),reason:'KEY_LOSS',affected_ids:['reviewer-b']};
 // s1 precedes the fixture's witness emergency, so use the pre-emergency witness pair.
 const keys={...x.o.x.keys};
 const common={base,roots,external_base_head_sha256:base.pins.head_sha256,external_root_roster_sha256:governanceDigest(roots),enrollment_challenge:'4a'.repeat(32)};
 const ep=E94.enrollmentPayload(common),es={'enroll-reviewer':sign([x.b,x.c],E94.messageFor('enroll-reviewer',ep)),'enroll-root':sign(rootKeys,E94.messageFor('enroll-root',ep))};
 for(const k of ['witness','publisher','recovery','custody'])es['enroll-'+k]=sign(keys[k],E94.messageFor('enroll-'+k,ep));
 const enrollment={payload:ep,signatures:es};
 const input={...common,enrollment,external_enrollment_sha256:E94.enrollmentDigest(enrollment),next_reviewers,incident,external_incident:{id:incident.id,evidence_sha256:incident.evidence_sha256},emergency_challenge:'5a'.repeat(32),external_observations:[]};
 const p=E94.emergencyPayload(input),s={'emergency-root':sign(rootKeys,E94.messageFor('emergency-root',p)),'emergency-incoming':sign([x.c,d],E94.messageFor('emergency-incoming',p))};
 for(const k of ['witness','publisher','recovery','custody'])s['emergency-'+k]=sign(keys[k],E94.messageFor('emergency-'+k,p));
 const receipt={payload:p,signatures:s};
 fn({x,d,keys,rootKeys,input:{...input,receipt,external_receipt_sha256:E94.receiptDigest(receipt)},receipt,enrollment});
 });}
const T95=require('./github-root-registry-v7195.cjs');
function registry95(fn){emergency94(o=>{
 const assessorKeys=[key('assessor-a'),key('assessor-b')],assessors=fixed(assessorKeys),review={id:'review-reviewer-b',evidence_sha256:'c'.repeat(64)};
 const input={emergency:o.input,assessors,external_assessor_roster_sha256:governanceDigest(assessors),review,external_review:{...review},challenge:'6a'.repeat(32),external_observations:[]};
 const p=T95.payloadFor(input),signatures={assessor:sign(assessorKeys,T95.messageFor('assessor',p)),'reviewer-possession':sign([o.x.c,o.d],T95.messageFor('reviewer-possession',p)),'root-confirmation':sign(o.rootKeys,T95.messageFor('root-confirmation',p))};
 for(const k of ['witness','publisher','recovery','custody'])signatures['consent-'+k]=sign(o.keys[k],T95.messageFor('consent-'+k,p));
 const receipt={payload:p,signatures},trust={...input,receipt,external_receipt_sha256:T95.receiptDigest(receipt)},records=T95.recordsFor(trust,3),pins=records.map(T95.stageDigest);
 fn({o,assessorKeys,trust,receipt,records,pins,dest:o.x.dest});
 });}
const T96=require('./github-root-succession-v7196.cjs');
function roots96(fn){registry95(x=>{
 const [a,b]=x.o.rootKeys,c=key('trust-root-c'),d=key('trust-root-d'),g=T96.genesisFor(x.trust,x.pins);
 const t0={base:x.trust,stage_pins:x.pins,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_approvals:[],external_observations:[]};
 function next(t,roster,approval,challenge,outgoing,incoming){
  const change={roster,approval},payload=T96.proposal({input:t,change,challenge});
  const signatures={'root-outgoing':sign(outgoing,T96.messageFor('root-outgoing',payload)),'root-incoming':sign(incoming,T96.messageFor('root-incoming',payload)),assessor:sign(x.assessorKeys,T96.messageFor('assessor',payload))};
  for(const k of ['witness','publisher','recovery','custody'])signatures['consent-'+k]=sign(x.o.keys[k],T96.messageFor('consent-'+k,payload));
  const r={change,payload,signatures},head=T96.recordDigest(r),records=[...t.records,r];
  return {r,t:{...t,records,external_challenges:[...t.external_challenges,challenge],external_approvals:[...t.external_approvals,approval],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const r1={revision:2,members:[{...a.member,revoked:true},b.member,c.member]},r2={revision:3,members:[{...a.member,revoked:true},{...b.member,revoked:true},c.member,d.member]};
 const s1=next(t0,r1,{id:'root-approval-one',evidence_sha256:'1'.repeat(64)},'7a'.repeat(32),[a,b],[b,c]);
 const s2=next(s1.t,r2,{id:'root-approval-two',evidence_sha256:'2'.repeat(64)},'8a'.repeat(32),[b,c],[c,d]);
 fn({x,a,b,c,d,t0,s1,s2,r1,r2,dest:x.dest});
 });}
const T97=require('./github-trust-succession-v7197.cjs');
function trust97(fn){roots96(x=>{
 const base=x.s1.t,external_base_head_sha256=base.pins.head_sha256,g=T97.genesisFor(base,external_base_head_sha256);
 const [a,b]=x.x.assessorKeys,c=key('assessor-c'),d=key('trust-root-d');
 const t0={base,external_base_head_sha256,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_approvals:[],external_observations:[]};
 function next(t,role,roster,approval,challenge,outgoing,incoming,peerKeys){
  const change={role,roster,approval},payload=T97.proposal({input:t,change,challenge}),peer=role==='root'?'assessor':'root';
  const signatures={[role+'-outgoing']:sign(outgoing,T97.messageFor(role+'-outgoing',payload)),[role+'-incoming']:sign(incoming,T97.messageFor(role+'-incoming',payload)),[peer+'-consent']:sign(peerKeys,T97.messageFor(peer+'-consent',payload))};
  for(const k of ['witness','publisher','recovery','custody'])signatures['consent-'+k]=sign(x.x.o.keys[k],T97.messageFor('consent-'+k,payload));
  const r={change,payload,signatures},head=T97.recordDigest(r),records=[...t.records,r];
  return {r,t:{...t,records,external_challenges:[...t.external_challenges,challenge],external_approvals:[...t.external_approvals,approval],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const ar={revision:2,members:[{...a.member,revoked:true},b.member,c.member]};
 const rr={revision:3,members:[{...x.a.member,revoked:true},{...x.b.member,revoked:true},x.c.member,d.member]};
 const s1=next(t0,'assessor',ar,{id:'assessor-approval-one',evidence_sha256:'3'.repeat(64)},'9a'.repeat(32),[a,b],[b,c],[x.b,x.c]);
 const s2=next(s1.t,'root',rr,{id:'root-approval-three',evidence_sha256:'4'.repeat(64)},'a9'.repeat(32),[x.b,x.c],[x.c,d],[b,c]);
 fn({x,a,b,c,d,ar,rr,t0,s1,s2,dest:x.dest});
 });}
const T98=require('./github-trust-emergency-v7198.cjs');
function emergency98(role,fn){trust97(x=>{
 const base=x.s2.t,external_base_head_sha256=base.pins.head_sha256,g=T98.genesisFor(base,external_base_head_sha256);
 const keys={root:[x.x.c,x.d],assessor:[x.b,x.c]},rosters={root:x.rr,assessor:x.ar};
 const t0={base,external_base_head_sha256,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_approvals:[],external_incidents:[],external_observations:[]};
 function replacement(k,newKey,kind,tag){
  const old=rosters[k],revoked=keys[k][0].member.id,roster={revision:old.revision+1,members:[...old.members.map(m=>m.id===revoked?{...m,revoked:true}:m),newKey.member].sort((a,b)=>a.id<b.id?-1:1)};
  const change={kind,role:k,roster,approval:{id:'approval-'+tag,evidence_sha256:'5'.repeat(64)}};
  if(kind==='EMERGENCY')change.incident={id:'incident-'+tag,evidence_sha256:'6'.repeat(64),reason:'KEY_LOSS',affected_ids:[revoked]};
  return {change,incoming:[keys[k][1],newKey]};
 }
 function next(t,change,challenge,incoming){
  const payload=T98.proposal({input:t,change,challenge}),k=change.role,peer=k==='root'?'assessor':'root',emergency=change.kind==='EMERGENCY',p=emergency?'emergency-':'';
  const signatures={[p+k+'-incoming']:sign(incoming,T98.messageFor(p+k+'-incoming',payload)),[p+peer+'-consent']:sign(keys[peer],T98.messageFor(p+peer+'-consent',payload))};
  if(!emergency)signatures[k+'-outgoing']=sign(keys[k],T98.messageFor(k+'-outgoing',payload));
  for(const role of ['witness','publisher','recovery','custody'])signatures[p+'consent-'+role]=sign(x.x.x.o.keys[role],T98.messageFor(p+'consent-'+role,payload));
  const r={change,payload,signatures},head=T98.recordDigest(r),records=[...t.records,r],i=change.incident;
  return {r,t:{...t,records,external_challenges:[...t.external_challenges,challenge],external_approvals:[...t.external_approvals,change.approval],external_incidents:[...t.external_incidents,i?{id:i.id,evidence_sha256:i.evidence_sha256}:null],pins:{...t.pins,head_sha256:head,floor_position:records.length,floor_sha256:head}}};
 }
 const first=replacement(role,key('zz-'+role+'-emergency'),'EMERGENCY',role+'-one'),oldKeys={...keys};
 const s1=next(t0,first.change,'ba'.repeat(32),first.incoming);keys[role]=first.incoming;rosters[role]=first.change.roster;
 const regular=replacement(role,key('zzz-'+role+'-rotation'),'ROTATE',role+'-two');
 const s2=next(s1.t,regular.change,'ca'.repeat(32),regular.incoming);
 fn({x,t0,s1,s2,first,regular,oldKeys,keys,rosters,replacement,next,role,dest:x.dest});
 });}
const T99=require('./github-trust-requalification-v7199.cjs');
function requal99(role,fn){emergency98(role,x=>{
 const base=x.s2.t,external_base_head_sha256=base.pins.head_sha256,panelKeys=[key('panel-a'),key('panel-b')],panel=fixed(panelKeys),external_panel_sha256=governanceDigest(panel);
 const g=T99.genesisFor(base,external_base_head_sha256,panel,external_panel_sha256),peer=role==='root'?'assessor':'root';
 const keys={...x.keys,[role]:x.regular.incoming};
 const t0={base,external_base_head_sha256,panel,external_panel_sha256,records:[],pins:{genesis_sha256:g,head_sha256:g,floor_position:0,floor_sha256:g},external_challenges:[],external_approvals:[],external_incidents:[],external_observations:[]};
 const review={incident_id:x.first.change.incident.id,incident_sha256:x.first.change.incident.evidence_sha256,recovery_record_sha256:T98.recordDigest(x.s1.r),roster_sha256:fullDigest(x.regular.change.roster)};
 const change={kind:'REQUALIFY',role,approval:{id:'requalify-'+role+'-one',evidence_sha256:'7'.repeat(64)},review};
 const challenge=crypto.createHash('sha256').update('v7199-requalification-'+role).digest('hex');
 const payload=T99.proposal({input:t0,change,challenge}),signatures={'requalify-panel':sign(panelKeys,T99.messageFor('requalify-panel',payload)),['requalify-'+role+'-possession']:sign(keys[role],T99.messageFor('requalify-'+role+'-possession',payload)),['requalify-'+peer+'-consent']:sign(keys[peer],T99.messageFor('requalify-'+peer+'-consent',payload))};
 for(const k of ['witness','publisher','recovery','custody'])signatures['requalify-consent-'+k]=sign(x.x.x.x.o.keys[k],T99.messageFor('requalify-consent-'+k,payload));
 const r={change,payload,signatures},head=T99.recordDigest(r),t1={...t0,records:[r],external_challenges:[challenge],external_approvals:[change.approval],external_incidents:[null],pins:{...t0.pins,head_sha256:head,floor_position:1,floor_sha256:head}};
 fn({x,t0,t1,r,change,challenge,keys,role,peer,panelKeys,dest:x.dest});
 });}
for(const role of ['root','assessor'])test('v7.199 inherited '+role+' restriction cleared only by independent requalification evidence',()=>requal99(role,x=>{
 assert.deepEqual(T99.verifyHistory(x.t0).restricted_roles,[role]);
 const r=T99.verifyHistory(x.t1);assert.deepEqual(r.restricted_roles,[]);assert.equal(r.requalifications,1);assert.equal(r.signatures_verified,14);assert.equal(r.reviewer_quarantined,true);assert.equal(r.authorization,'DENY');
 const a=x.x.replacement(x.peer,key('zz-'+x.peer+'-after-review'),'EMERGENCY','other-after-review'),c=crypto.createHash('sha256').update('later-peer').digest('hex');
 assert.throws(()=>T99.proposal({input:x.t0,change:a.change,challenge:c}),/Restricted peer/);
 assert.equal(T99.proposal({input:x.t1,change:a.change,challenge:c}).kind,'EMERGENCY');
}));
test('v7.199 every requalification signature pair mandatory',()=>requal99('root',x=>{for(const k of Object.keys(x.r.signatures))assert.throws(()=>T99.verifyHistory({...x.t1,records:[{...x.r,signatures:{...x.r.signatures,[k]:[]}}]}),/Two signatures/);}));
test('v7.199 exact incident record and current roster binding mandatory',()=>requal99('assessor',x=>{for(const k of Object.keys(x.change.review))assert.throws(()=>T99.proposal({input:x.t0,change:{...x.change,review:{...x.change.review,[k]:'0'.repeat(64)}},challenge:x.challenge}),/Historical review binding mismatch/);}));
test('v7.199 independent panel cannot reuse retired historical root or assessor key',()=>requal99('root',x=>{const panel=fixed([x.x.x.x.a,x.panelKeys[0]].sort((a,b)=>a.member.id<b.member.id?-1:1));assert.throws(()=>T99.genesisFor(x.t0.base,x.t0.external_base_head_sha256,panel,governanceDigest(panel)),/overlaps/);}));
test('v7.199 independent panel base and approval pins enforced',()=>requal99('root',x=>{for(const k of ['external_base_head_sha256','external_panel_sha256'])assert.throws(()=>T99.verifyHistory({...x.t0,[k]:'0'.repeat(64)}),/mismatch/);assert.throws(()=>T99.verifyHistory({...x.t1,external_approvals:[{...x.change.approval,evidence_sha256:'0'.repeat(64)}]}),/approval anchor mismatch/);}));
test('v7.199 retired keys cannot prove current possession after ordinary rotation',()=>requal99('assessor',x=>{const k='requalify-assessor-possession',signatures={...x.r.signatures,[k]:sign(x.x.oldKeys.assessor,T99.messageFor(k,x.r.payload))};assert.throws(()=>T99.verifyHistory({...x.t1,records:[{...x.r,signatures}]}),/Wrong or revoked/);}));
test('v7.199 prior challenges and review identities rejected',()=>requal99('root',x=>{assert.throws(()=>T99.proposal({input:x.t0,change:x.change,challenge:x.t0.base.external_challenges[0]}),/replayed root challenge/);assert.throws(()=>T99.proposal({input:x.t0,change:{...x.change,approval:x.x.first.change.approval},challenge:x.challenge}),/replayed approval/);}));
test('v7.199 signed observations checked historically and wrong domains refused',()=>requal99('root',x=>{assert.equal(T99.verifyHistory({...x.t1,external_observations:[x.r]}).position,1);const signatures={...x.r.signatures,'requalify-panel':sign(x.panelKeys,T99.messageFor('root-outgoing',x.r.payload))};assert.throws(()=>T99.verifyHistory({...x.t1,external_observations:[{...x.r,signatures}]}),/signature rejected/);}));
test('v7.199 immutable requalification record and retained failure lock',()=>requal99('assessor',x=>{T99.append({directory:x.dest,record:x.r,trust:x.t1,previous_trust:x.t0});assert.equal(T99.recover({directory:x.dest,trust:x.t1}).requalifications,1);assert.throws(()=>T99.append({directory:x.dest,record:x.r,trust:x.t1}),/previous anchors/);assert.equal(T99.recover({directory:x.dest,trust:x.t1}).writer_lock_present,true);}));
