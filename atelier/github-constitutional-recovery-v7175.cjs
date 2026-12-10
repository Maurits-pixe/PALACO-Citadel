'use strict';
// Quiescent private POSIX storage only. Observation is not proof of process death.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {FILE,LOCK,recover}=require('./github-atomic-constitutional-registry-v7174.cjs');
const {rosterDigest}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-CONSTITUTIONAL-RECOVERY-V7175\0',MAX_LOCK_BYTES=4096;
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain recovery record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected recovery fields');}
function statKey(s){return [s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].map(String).join(':');}
function lockObservation(directory){
 const file=path.join(path.resolve(directory),LOCK);
 let s;try{s=fs.lstatSync(file,{bigint:true});}catch(e){if(e.code==='ENOENT')return {present:false,sha256:null,byte_count:0,identity:null};throw e;}
 assert.ok(s.isFile()&&s.nlink===1n&&s.size<=BigInt(MAX_LOCK_BYTES),'Invalid or oversized recovery lock');
 assert.ok(fs.constants.O_NOFOLLOW,'Recovery requires O_NOFOLLOW');
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const before=fs.fstatSync(fd,{bigint:true});
  assert.ok(before.isFile()&&before.nlink===1n&&statKey(before)===statKey(s),'Recovery lock changed before read');
  const bytes=Buffer.alloc(Number(before.size));let offset=0;
  while(offset<bytes.length){const n=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);assert.ok(n>0,'Truncated recovery lock');offset+=n;}
  assert.equal(statKey(fs.fstatSync(fd,{bigint:true})),statKey(before),'Recovery lock changed during read');
  assert.equal(statKey(fs.lstatSync(file,{bigint:true})),statKey(before),'Recovery lock path changed');
  return {present:true,sha256:sha(bytes),byte_count:bytes.length,identity:statKey(before)};
 }finally{fs.closeSync(fd);}
}

function snapshotIdentity(dir){
 const s=fs.lstatSync(path.join(dir,FILE),{bigint:true});
 assert.ok(s.isFile()&&s.nlink===1n,'Invalid committed snapshot');return statKey(s);
}
function observeRecovery({directory,context,pins,expected_snapshot_sha256}){
 const dir=path.resolve(directory),st=fs.lstatSync(dir);
 assert.ok(st.isDirectory()&&!st.isSymbolicLink(),'Invalid recovery directory');
 const before=lockObservation(dir),identity=snapshotIdentity(dir);
 const stored=recover({directory:dir,context,pins,expected_snapshot_sha256});
 assert.equal(snapshotIdentity(dir),identity,'Snapshot changed across verification');
 assert.deepEqual(lockObservation(dir),before,'Lock changed across verification');
 assert.equal(stored.lock_present,before.present,'Lock observation differs');
 return {stored,lock:{present:before.present,sha256:before.sha256,byte_count:before.byte_count},pins};
}
function normalizedWitnesses(witnesses){
 assert.ok(Array.isArray(witnesses)&&witnesses.length===2,'Two recovery witnesses required');
 const ids=new Set(),keys=new Set();let last='';
 return witnesses.map(w=>{
  exact(w,['id','public_key_pem','spki_sha256']);
  assert.ok(isId(w.id)&&w.id>last&&!ids.has(w.id),'Distinct ordered witness identities required');last=w.id;ids.add(w.id);
  assert.ok(isSha(w.spki_sha256)&&!keys.has(w.spki_sha256),'Distinct recovery keys required');keys.add(w.spki_sha256);
  assert.ok(typeof w.public_key_pem==='string'&&w.public_key_pem.length<=4096,'Invalid witness public key');
  const key=crypto.createPublicKey(w.public_key_pem);assert.equal(key.asymmetricKeyType,'ed25519');
  assert.equal(sha(key.export({format:'der',type:'spki'})),w.spki_sha256,'Recovery SPKI mismatch');
  assert.equal(key.export({format:'pem',type:'spki'}),w.public_key_pem,'Noncanonical witness public key');
  return {id:w.id,public_key_pem:w.public_key_pem,spki_sha256:w.spki_sha256};
 });
}
function witnessDigest(w){return sha(DOMAIN+'roster\0'+JSON.stringify(normalizedWitnesses(w)));}
function payloadFor({storage_id,recovery_id,observation,witnesses}){
 assert.ok(isId(storage_id)&&isId(recovery_id)&&storage_id!==recovery_id,'Distinct storage and recovery IDs required');
 const {stored,lock,pins}=observation,v=stored.verified;
 assert.equal(v.authorization,'DENY');assert.equal(stored.lock_clearance_approved,false);
 const roster=normalizedWitnesses(witnesses);
 for(const w of roster)for(const r of [v.runtime,v.governance,v.checkpoint])for(const m of r.members)
  assert.ok(w.id!==m.id&&w.spki_sha256!==m.spki_sha256,'Recovery witness overlaps historical role');
 return {schema:'palaco.citadel.constitutional-recovery-observation/1',storage_id,recovery_id,
  snapshot_sha256:stored.snapshot_sha256,head_sha256:v.head_sha256,position:v.position,
  genesis_sha256:pins.genesis_sha256,floor_position:pins.floor_position,floor_sha256:pins.floor_sha256,
  runtime_roster_sha256:rosterDigest(v.runtime),governance_roster_sha256:rosterDigest(v.governance),checkpoint_roster_sha256:rosterDigest(v.checkpoint),
  lock_present:lock.present,lock_sha256:lock.sha256,lock_byte_count:lock.byte_count,
  recovery_witness_roster_sha256:witnessDigest(roster),scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false,lock_clearance_approved:false};
}
function messageFor(payload){return Buffer.from(DOMAIN+'observation\0'+JSON.stringify(payload));}
function recoveryDigest(payload,signatures){return sha(DOMAIN+'receipt\0'+JSON.stringify({payload,signatures}));}
// Internal signature primitive; caller must independently verify observation provenance.
function verifySignedObservation({observation,external_storage_id,external_recovery_id,external_witness_roster_sha256,external_recovery_sha256,witnesses,payload,signatures,spent_ids,external_observations}){
 const roster=normalizedWitnesses(witnesses);
 assert.ok(isSha(external_witness_roster_sha256)&&witnessDigest(roster)===external_witness_roster_sha256,'External witness roster anchor mismatch');
 const expected=payloadFor({storage_id:external_storage_id,recovery_id:external_recovery_id,observation,witnesses:roster});
 assert.deepEqual(payload,expected,'Recovery observation mismatch');
 assert.ok(Array.isArray(spent_ids)&&spent_ids.length<=100000&&spent_ids.every(isId),'Invalid spent recovery IDs');
 assert.ok(!spent_ids.includes(payload.recovery_id),'Recovery ID replay');
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Two recovery signatures required');
 for(let i=0;i<2;i++){
  const s=signatures[i],w=roster[i];exact(s,['id','spki_sha256','signature']);
  assert.equal(s.id,w.id,'Recovery signer identity mismatch');assert.equal(s.spki_sha256,w.spki_sha256,'Recovery signer pin mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid recovery signature');
  const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(expected),crypto.createPublicKey(w.public_key_pem),b),'Recovery signature rejected');
 }
 const digest=recoveryDigest(expected,signatures);
 assert.ok(isSha(external_recovery_sha256)&&digest===external_recovery_sha256,'External recovery digest mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 const seen=new Map();
 for(const o of external_observations){
  exact(o,['recovery_id','recovery_sha256']);assert.ok(isId(o.recovery_id)&&isSha(o.recovery_sha256),'Invalid recovery observation');
  assert.ok(!seen.has(o.recovery_id)||seen.get(o.recovery_id)===o.recovery_sha256,'Recovery split view');seen.set(o.recovery_id,o.recovery_sha256);
 }
 assert.ok(!seen.has(expected.recovery_id)||seen.get(expected.recovery_id)===digest,'Conflicting recovery observation');
 return Object.freeze({...expected,schema:'palaco.citadel.verified-constitutional-recovery/1',recovery_sha256:digest,
  witness_signatures_verified:2,actual_crash_verified:false,writer_death_verified:false,independent_organizations_verified:false,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
function verifyRecoveryAttestation(input){
 const observation=observeRecovery(input);
 return verifySignedObservation({...input,observation});
}
module.exports={DOMAIN,MAX_LOCK_BYTES,observeRecovery,witnessDigest,payloadFor,messageFor,recoveryDigest,verifyRecoveryAttestation,verifySignedObservation};
