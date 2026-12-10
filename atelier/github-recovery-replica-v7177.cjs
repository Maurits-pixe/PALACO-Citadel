'use strict';
// Offline historical replay, no live filesystem access or replica transport.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const {snapshotText,MAX_BYTES}=require('./github-atomic-constitutional-registry-v7174.cjs');
const {verifyHistory}=require('./github-governance-checkpoints-v7173.cjs');
const {verifySignedObservation,MAX_LOCK_BYTES}=require('./github-constitutional-recovery-v7175.cjs');
const {decode,body,signed,MAX_TOTAL}=require('./github-recovery-custody-ledger-v7176.cjs');
const DOMAIN='PALACO-CITADEL-RECOVERY-REPLICA-V7177\0',MAX_ARCHIVES=64,MAX_ARCHIVE_TOTAL=64*1024*1024;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected fields');}
function bytes(b,max){assert.ok(Buffer.isBuffer(b)&&Object.getPrototypeOf(b)===Buffer.prototype&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype&&b.length<=max,'Invalid archive bytes');return Buffer.from(b);}
function replayArchive(archive,trust){
 exact(archive,['snapshot_bytes','lock_bytes','payload','witnesses','signatures']);
 const raw=bytes(archive.snapshot_bytes,MAX_BYTES);
 assert.ok(hex(trust.expected_snapshot_sha256)&&sha(raw)===trust.expected_snapshot_sha256,'Archive snapshot digest mismatch');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw),value=JSON.parse(text);
 assert.equal(snapshotText(value.entries),text,'Non-exact archived snapshot');
 const {context,pins}=trust;exact(context,['base','checkpoints','externalIncidents','externalObservations']);
 const v=verifyHistory({...context,entries:value.entries,pins});
 const lock=archive.lock_bytes===null?{present:false,sha256:null,byte_count:0}:(()=>{const b=bytes(archive.lock_bytes,MAX_LOCK_BYTES);return {present:true,sha256:sha(b),byte_count:b.length};})();
 const observation={stored:{verified:v,snapshot_sha256:trust.expected_snapshot_sha256,lock_clearance_approved:false},pins,lock};
 const report=verifySignedObservation({...trust,observation,payload:archive.payload,witnesses:archive.witnesses,signatures:archive.signatures});
 return {report,roles:[...v.runtime.members,...v.governance.members,...v.checkpoint.members,...archive.witnesses]};
}
function verifyArchive(archive,trust){return Object.freeze({...replayArchive(archive,trust).report,current_lock_state_verified:false,physical_custody_verified:false});}
function replayLedger({ledger_bytes,archives,external_anchors,external_archive_trust}){
 const raw=bytes(ledger_bytes,MAX_TOTAL),entries=decode(raw),a=external_anchors;
 exact(a,['storage_id','genesis_sha256','head_sha256','floor_sequence','floor_sha256','ledger_sha256']);
 assert.ok(id(a.storage_id)&&['genesis_sha256','head_sha256','floor_sha256','ledger_sha256'].every(k=>hex(a[k])),'External ledger anchors required');
 assert.equal(sha(raw),a.ledger_sha256,'External ledger bytes mismatch');
 assert.ok(Number.isSafeInteger(a.floor_sequence)&&a.floor_sequence>=0&&a.floor_sequence<=entries.length,'Invalid floor');
 assert.ok(Array.isArray(archives)&&Array.isArray(external_archive_trust)&&entries.length<=MAX_ARCHIVES&&archives.length===entries.length&&external_archive_trust.length===entries.length,'Archive count mismatch');
 let head=a.genesis_sha256,floor=a.floor_sequence===0?head:null,total=0;const spent=new Set(),roles=[],receipts=[];
 for(let i=0;i<entries.length;i++){
  const arc=archives[i],t=external_archive_trust[i],e=entries[i];
  assert.ok(Buffer.isBuffer(arc.snapshot_bytes)&&(arc.lock_bytes===null||Buffer.isBuffer(arc.lock_bytes)),'Archive bytes required');
  total+=arc.snapshot_bytes.length+(arc.lock_bytes?.length??0);assert.ok(total<=MAX_ARCHIVE_TOTAL,'Archive total budget');
  const r=replayArchive(arc,t),att=r.report;
  assert.equal(att.storage_id,a.storage_id,'Storage identity mismatch');assert.ok(!spent.has(att.recovery_id),'Recovery ID replay');spent.add(att.recovery_id);
  assert.deepEqual(e,signed(body({storage_id:a.storage_id,sequence:i+1,previous_sha256:head,attestation:att})),'Historical ledger entry mismatch');
  roles.push(...r.roles);receipts.push(att.recovery_sha256);head=e.entry_sha256;if(i+1===a.floor_sequence)floor=head;
 }
 assert.equal(head,a.head_sha256,'External head mismatch');assert.equal(floor,a.floor_sha256,'External floor mismatch');
 return {roles,report:{schema:'palaco.citadel.offline-recovery-ledger/1',storage_id:a.storage_id,sequence:entries.length,genesis_sha256:a.genesis_sha256,head_sha256:head,floor_sequence:a.floor_sequence,floor_sha256:floor,ledger_sha256:a.ledger_sha256,
  recovery_receipts_sha256:hash('receipts',receipts),historical_attestations_verified:entries.length,current_lock_state_verified:false,physical_custody_verified:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false}};
}
function verifyLedger(input){return Object.freeze(replayLedger(input).report);}
function replicaRoster(roster){
 assert.ok(Array.isArray(roster)&&roster.length===2,'Two replica identities required');let last='';const pins=new Set();
 return roster.map(r=>{exact(r,['id','spki_sha256','public_key_pem']);assert.ok(id(r.id)&&r.id>last&&hex(r.spki_sha256)&&!pins.has(r.spki_sha256),'Distinct ordered replica identities and keys required');last=r.id;pins.add(r.spki_sha256);
  assert.ok(typeof r.public_key_pem==='string'&&r.public_key_pem.length<=4096,'Replica key budget');
  const k=crypto.createPublicKey(r.public_key_pem);assert.equal(k.asymmetricKeyType,'ed25519');assert.equal(sha(k.export({type:'spki',format:'der'})),r.spki_sha256,'Replica pin mismatch');
  assert.equal(k.export({type:'spki',format:'pem'}),r.public_key_pem,'Noncanonical replica key');return {id:r.id,spki_sha256:r.spki_sha256,public_key_pem:r.public_key_pem};});
}
function replicaDigest(roster){return hash('roster',replicaRoster(roster));}
function replicaPayload(report,roster,index,challenge){
 const r=replicaRoster(roster);assert.ok(index===0||index===1);assert.ok(hex(challenge),'External challenge required');
 return {schema:'palaco.citadel.recovery-replica-receipt/1',replica_id:r[index].id,peer_id:r[1-index].id,replica_roster_sha256:replicaDigest(r),challenge,
  ledger:report,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function messageFor(p){return Buffer.from(DOMAIN+'replica\0'+JSON.stringify(p));}
function verifyReplicas({replicas,external_roster,external_roster_sha256,external_challenge,external_observations}){
 const roster=replicaRoster(external_roster);assert.equal(replicaDigest(roster),external_roster_sha256,'External replica roster mismatch');
 assert.ok(Array.isArray(replicas)&&replicas.length===2,'Two replicas required');
 const a=replayLedger(replicas[0].input),b=replayLedger(replicas[1].input);
 assert.deepEqual(a.report,b.report,'Replica split view');
 for(const r of roster)for(const m of [...a.roles,...b.roles])assert.ok(r.id!==m.id&&r.spki_sha256!==m.spki_sha256,'Replica key overlaps historical role');
 for(let i=0;i<2;i++){
  const x=replicas[i],p=replicaPayload(a.report,roster,i,external_challenge);
  assert.deepEqual(x.payload,p,'Replica receipt binding mismatch');
  assert.ok(typeof x.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(x.signature),'Invalid replica signature encoding');
  const sig=Buffer.from(x.signature,'base64url');assert.equal(sig.length,64);assert.equal(sig.toString('base64url'),x.signature);
  assert.ok(crypto.verify(null,messageFor(p),crypto.createPublicKey(roster[i].public_key_pem),sig),'Replica signature rejected');
 }
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['storage_id','sequence','head_sha256','ledger_sha256']);assert.equal(o.storage_id,a.report.storage_id);assert.equal(o.sequence,a.report.sequence,'Observation position mismatch');assert.equal(o.head_sha256,a.report.head_sha256,'Conflicting replica head');assert.equal(o.ledger_sha256,a.report.ledger_sha256,'Conflicting replica bytes');}
 return Object.freeze({...a.report,schema:'palaco.citadel.verified-replica-recovery-ledger/1',replica_signatures_verified:2,replica_reports_match:true,independent_organizations_verified:false,remote_storage_verified:false,challenge_freshness_verified:false});
}
module.exports={DOMAIN,MAX_ARCHIVES,verifyArchive,verifyLedger,replicaDigest,replicaPayload,messageFor,verifyReplicas};
