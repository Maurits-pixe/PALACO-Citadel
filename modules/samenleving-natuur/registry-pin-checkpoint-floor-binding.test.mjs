import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';
import {inspectCheckpointFloorBinding as inspect} from './registry-pin-checkpoint-floor-binding.mjs';
import {inspectSignedCheckpointFloorReader as inspectSignedReader,SIGNED_FLOOR_READER_SCHEMA} from './registry-pin-signed-checkpoint-floor-reader.mjs';
const signKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const storeKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attacker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const governor=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const fp=k=>createHash('sha256').update(k.publicKey.export({format:'der',type:'spki'})).digest('hex');
const jwk=k=>{const j=k.publicKey.export({format:'jwk'});return {kty:'EC',crv:'P-256',x:j.x,y:j.y};};
function fixture(){
 const receipt={schema:RECEIPT,registryKey:'citadel-draft',nonceSha256:'a'.repeat(64),
  readerId:'reader-east',epoch:8,anchorSha256:'b'.repeat(64),
  evidenceSha256:'c'.repeat(64),receiptSha256:'0'.repeat(64)};
 receipt.receiptSha256=computeNonceRecoveryReceiptDigest(receipt);
 const signerId='receipt-signer';
 const receiptSignature=sign('sha256',Buffer.concat([Buffer.from('PALACO-CITADEL-SIGNED-NONCE-RECOVERY-RECEIPT-V1\n'),
  Buffer.from(JSON.stringify({receipt,signerId}))]),signKey.privateKey).toString('base64url');
 const expectedReceipt={registryKey:receipt.registryKey,nonceSha256:receipt.nonceSha256,
  readerId:receipt.readerId,epoch:receipt.epoch,anchorSha256:receipt.anchorSha256,
  evidenceSha256:receipt.evidenceSha256};
 const snapshot={schema:STORAGE,registryKey:receipt.registryKey,nonceSha256:receipt.nonceSha256,
  readerId:receipt.readerId,epoch:receipt.epoch,anchorSha256:receipt.anchorSha256,
  evidenceSha256:receipt.evidenceSha256,receiptSha256:receipt.receiptSha256,
  transactionSha256:'d'.repeat(64),storeVersion:15,commitState:'COMMITTED'};
 const storeId='storage-one';
 const storageSignature=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-NONCE-STORAGE-ATTESTATION-V1\n'),
  Buffer.from(JSON.stringify({snapshot,storeId}))]),storeKey.privateKey).toString('base64url');
 return {signedReceipt:{envelope:{receipt,signerId,signerPublicJwk:jwk(signKey),
    expectedSignerFingerprint:fp(signKey),signatureBase64Url:receiptSignature},
   expectedReceipt,expectedSignerId:signerId,expectedSignerFingerprint:fp(signKey)},
  storageAttestation:{snapshot,storeId,storePublicJwk:jwk(storeKey),
   expectedStoreFingerprint:fp(storeKey),signatureBase64Url:storageSignature},
  expectedStoreId:storeId,expectedStoreFingerprint:fp(storeKey),
  minimumStoreVersion:15,expectedTransactionSha256:'d'.repeat(64)};
}
function setup(){
 const reconciliation=fixture();
 const claim={schema:ROSTER,registryKey:'citadel-draft',generation:12,
  previousRosterSha256:'1'.repeat(64),activeSignerId:'storage-one',
  activeSignerFingerprint:fp(storeKey),revokedSignerFingerprints:[fp(attacker)]};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n'),
  Buffer.from(JSON.stringify(claim))]),governor.privateKey).toString('base64url');
 return {reconciliation,roster:{envelope:{claim,
  governorPublicJwk:jwk(governor),governorFingerprint:fp(governor),signatureBase64Url},
  expectedGovernorFingerprint:fp(governor),expectedRegistryKey:'citadel-draft',
  expectedGeneration:12,expectedPreviousRosterSha256:'1'.repeat(64),
  priorRevokedSignerFingerprints:[fp(attacker)]}};
}
const witness=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
function witnessed(){
 const rosterBoundCommit=setup();
 const bound=inspectRosterBoundNonceCommit(rosterBoundCommit);
 assert.equal(bound.verified,true);
 const checkpoint={registryKey:'citadel-draft',generation:12,
  rosterSha256:bound.rosterSha256,checkpointSequence:44};
 const witnessId='witness-east';
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-ROSTER-CHECKPOINT-WITNESS-V1\n'),
  Buffer.from(JSON.stringify({checkpoint,witnessId}))]),witness.privateKey).toString('base64url');
 return {rosterBoundCommit,checkpointEnvelope:{checkpoint,witnessId,
  witnessPublicJwk:jwk(witness),witnessFingerprint:fp(witness),signatureBase64Url},
  expectedWitnessId:witnessId,expectedWitnessFingerprint:fp(witness),
  minimumCheckpointSequence:44};
}
function setupBinding(){
 const witnessedCheckpoint=witnessed();
 const checkpoint=witnessedCheckpoint.checkpointEnvelope.checkpoint;
 return {witnessedCheckpoint,floorReadback:{
  registryKey:checkpoint.registryKey,checkpointSequence:44,
  rosterGeneration:checkpoint.generation,rosterSha256:checkpoint.rosterSha256,revision:7},
  expectedFloorRevision:7};
}
function denied(x,reason){
 const result=inspect(x);assert.equal(result.matched,false,JSON.stringify(result));
 assert.equal(result.reason,reason);assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);assert.equal(result.stateChanged,false);
}
test('signed witness matches committed floor without granting authority',()=>{
 const result=inspect(setupBinding());assert.equal(result.matched,true,JSON.stringify(result));
 assert.equal(result.checkpointSequence,44);assert.equal(result.floorRevision,7);
 assert.equal(result.trust,'NOT_ESTABLISHED');assert.equal(result.authorization,'DENY');
 assert.equal(result.releaseAllowed,false);
});
test('floor revision mismatch is refused',()=>{
 const x=setupBinding();x.expectedFloorRevision=8;denied(x,'FLOOR_REVISION_MISMATCH');
});
test('floor below minimum checkpoint is refused',()=>{
 const x=setupBinding();x.floorReadback.checkpointSequence=43;
 denied(x,'FLOOR_BELOW_PROTECTED_MINIMUM');
});
test('stale witness behind committed floor is refused',()=>{
 const x=setupBinding();x.floorReadback.checkpointSequence=45;
 denied(x,'STALE_WITNESS_CHECKPOINT');
});
test('witness ahead of committed floor is refused',()=>{
 const x=setupBinding();x.witnessedCheckpoint.minimumCheckpointSequence=43;
 x.floorReadback.checkpointSequence=43;
 denied(x,'WITNESS_AHEAD_OF_COMMITTED_FLOOR');
});
test('same sequence with forked register hash is refused',()=>{
 const x=setupBinding();x.floorReadback.rosterSha256='f'.repeat(64);
 denied(x,'FLOOR_ROSTER_FORK');
});
test('same sequence with different register generation is refused',()=>{
 const x=setupBinding();x.floorReadback.rosterGeneration=13;
 denied(x,'FLOOR_ROSTER_FORK');
});
test('foreign registry is refused',()=>{
 const x=setupBinding();x.floorReadback.registryKey='other-registry';
 denied(x,'FLOOR_REGISTRY_MISMATCH');
});
test('witness signature forgery is refused even with matching floor',()=>{
 const x=setupBinding();x.witnessedCheckpoint.checkpointEnvelope.signatureBase64Url=
 sign('sha256',Buffer.from('fake'),attacker.privateKey).toString('base64url');
 denied(x,'WITNESS_INVALID_WITNESS_SIGNATURE');
});
test('roster rollback cannot be masked by floor data',()=>{
 const x=setupBinding();x.witnessedCheckpoint.rosterBoundCommit.roster.expectedGeneration=13;
 denied(x,'WITNESS_ROSTER_BOUND_KEY_ROSTER_ROSTER_ROLLBACK_OR_FORK');
});
test('missing readback evidence is refused',()=>{
 const x=setupBinding();x.floorReadback={};
 denied(x,'INVALID_FLOOR_EVIDENCE');
});
test('getter injection is refused without evaluating accessor',()=>{
 const x=setupBinding();let invoked=0;
 Object.defineProperty(x.floorReadback,'checkpointSequence',{get(){invoked++;throw Error('trap');}});
 denied(x,'INVALID_FLOOR_EVIDENCE');assert.equal(invoked,0);
});
test('symbol injection is refused',()=>{
 const x=setupBinding();x[Symbol('extra')]=true;
 denied(x,'INVALID_FLOOR_EVIDENCE');
});

if(process.env.CITADEL_EPHEMERAL_CI_ONLY==='1'){
 test('isolated PostgreSQL committed floor readback matches witness and rejects stale/forked readbacks',()=>{
  assert.equal(process.env.PGHOST,'127.0.0.1');
  assert.equal(process.env.PGPORT,'5432');
  assert.equal(process.env.PGDATABASE,'postgres');
  assert.equal(process.env.PGUSER,'postgres');
  const schema='citadel_floor_binding_ci';
  const role='citadel_floor_reader_ci_role';
  const disposablePassword='citadel_disposable_floor_reader_qa';
  let roleCreated=false;
  // Separate TCP-authenticated database user: never SET ROLE in admin session.
  function readerSql(statement,expectFailure=false){
   const env={...process.env,PGUSER:role,PGPASSWORD:disposablePassword};
   const result=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],
    {input:statement,encoding:'utf8',timeout:15000,env});
   if(expectFailure){assert.notEqual(result.status,0,'reduced role accepted forbidden operation');return null;}
   assert.equal(result.status,0,result.stderr);
   return result.stdout.trim();
  }
  function sql(statement){
   const result=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],
    {input:statement,encoding:'utf8',timeout:15000});
   assert.equal(result.status,0,result.stderr);
   return result.stdout.trim();
  }
  const evidence=setupBinding();
  const floor=evidence.floorReadback;
  // This fixture commits a synthetic, preverified witness checkpoint.
  // The database is disposable, not an independent trust anchor.
  try{
   sql('CREATE SCHEMA '+schema+'; CREATE TABLE '+schema+'.floor ('+
    'registry_key text PRIMARY KEY,checkpoint_sequence bigint NOT NULL,'+
    'roster_generation bigint NOT NULL,roster_sha256 char(64) NOT NULL,'+
    'revision bigint NOT NULL);');
   sql("CREATE ROLE "+role+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "+
    "NOREPLICATION PASSWORD '"+disposablePassword+"';");
   roleCreated=true;
   sql('REVOKE ALL ON SCHEMA '+schema+' FROM PUBLIC; REVOKE ALL ON ALL TABLES IN SCHEMA '+
    schema+' FROM PUBLIC; GRANT USAGE ON SCHEMA '+schema+' TO '+role+
    '; GRANT SELECT ON '+schema+'.floor TO '+role+';');
   const identity=readerSql("SELECT session_user||'|'||current_user||'|'||"+
    "CASE WHEN rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication "+
    "THEN 'PRIVILEGED' ELSE 'UNPRIVILEGED' END "+
    "FROM pg_roles WHERE rolname=current_user;");
   assert.equal(identity,role+'|'+role+'|UNPRIVILEGED');
   const badLogin=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1','-c','SELECT 1'],
    {encoding:'utf8',timeout:15000,
     env:{...process.env,PGUSER:role,PGPASSWORD:'intentionally-wrong-password'}});
   assert.notEqual(badLogin.status,0,'invalid reader password authenticated');
   readerSql('UPDATE '+schema+'.floor SET revision=99;',true);
   readerSql("INSERT INTO "+schema+".floor VALUES ('foreign-registry',1,1,repeat('a',64),1);",true);
   readerSql('DELETE FROM '+schema+'.floor;',true);
   readerSql('TRUNCATE '+schema+'.floor;',true);
   readerSql('CREATE TABLE '+schema+'.forgery(x integer);',true);
   readerSql('SET ROLE postgres;',true);
   readerSql('ALTER ROLE '+role+' SUPERUSER;',true);
   sql('BEGIN; INSERT INTO '+schema+'.floor VALUES ('+
    "'citadel-draft',44,12,'"+floor.rosterSha256+"',7); COMMIT;");
   function readback(){
    const raw=readerSql('BEGIN READ ONLY; SELECT row_to_json(f)::text FROM ('+
     'SELECT registry_key AS "registryKey",checkpoint_sequence AS "checkpointSequence",'+
     'roster_generation AS "rosterGeneration",roster_sha256 AS "rosterSha256",'+
     'revision FROM '+schema+".floor WHERE registry_key='citadel-draft'"+
     ') f; COMMIT;');
    assert.ok(raw,'no committed floor readback');
    return JSON.parse(raw);
   }
   evidence.floorReadback=readback();
   assert.equal(inspect(evidence).matched,true);
   // Synthetic signing key is deliberately separate from DB credential,
   // but its custody and session identity are not externally attested.
   const signedReader=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
   const readerFingerprint=fp(signedReader);
   const readerId='floor-reader-ci';
   function signedReadback(){
    const claim={schema:SIGNED_FLOOR_READER_SCHEMA,
     floorReadback:{...evidence.floorReadback},readerId,
     databaseRole:role,authMode:'postgres-password-login'};
    const signatureBase64Url=sign('sha256',Buffer.concat([
     // Domain separator is one newline byte, not a literal backslash plus n.
     Buffer.from('PALACO-CITADEL-SIGNED-FLOOR-READER-V1\n'),
     Buffer.from(JSON.stringify(claim))]),signedReader.privateKey).toString('base64url');
    const signedBytes=Buffer.concat([
     Buffer.from('PALACO-CITADEL-SIGNED-FLOOR-READER-V1\n'),
     Buffer.from(JSON.stringify(claim))]);
    assert.equal(signedBytes['PALACO-CITADEL-SIGNED-FLOOR-READER-V1'.length],10,
     'signed-reader domain separator must contain a newline byte');
    assert.equal(verify('sha256',signedBytes,signedReader.publicKey,
     Buffer.from(signatureBase64Url,'base64url')),true,
     'database readback fixture must validate against its own signed bytes');
    return {checkpointBinding:evidence,readerAttestation:{
     claim,readerPublicJwk:jwk(signedReader),
     readerFingerprint,signatureBase64Url},
     expectedReaderId:readerId,expectedReaderFingerprint:readerFingerprint,
     expectedDatabaseRole:role};
   }
   const signedEvidence=signedReadback();
   const signedResult=inspectSignedReader(signedEvidence);
   assert.equal(signedResult.readerEvidenceValid,true,JSON.stringify(signedResult));
   assert.equal(signedResult.authorization,'DENY');
   assert.equal(signedResult.trust,'NOT_ESTABLISHED');
   // Another user-provided role or forged signature cannot bind to the readback.
   const fakeRole=structuredClone(signedEvidence);
   fakeRole.expectedDatabaseRole='other_floor_role';
   assert.equal(inspectSignedReader(fakeRole).reason,'READER_IDENTITY_PIN_MISMATCH');
   const forgedSignature=structuredClone(signedEvidence);
   forgedSignature.readerAttestation.signatureBase64Url=sign(
    'sha256',Buffer.from('fake'),attacker.privateKey).toString('base64url');
   assert.equal(inspectSignedReader(forgedSignature).reason,'INVALID_READER_SIGNATURE');
   // The same signed witness cannot validate a conflicting committed floor.
   sql('BEGIN; UPDATE '+schema+".floor SET roster_sha256=repeat('f',64)"+
    " WHERE registry_key='citadel-draft'; COMMIT;");
   evidence.floorReadback=readback();
   denied(evidence,'FLOOR_ROSTER_FORK');
   // An existing lower witness is stale after a higher floor commit.
   sql('BEGIN; UPDATE '+schema+'.floor SET checkpoint_sequence=45,'+
    "roster_sha256='"+floor.rosterSha256+"',revision=8"+
    " WHERE registry_key='citadel-draft'; COMMIT;");
   evidence.expectedFloorRevision=8;
   evidence.floorReadback=readback();
   denied(evidence,'STALE_WITNESS_CHECKPOINT');
   const count=sql('BEGIN READ ONLY; SELECT count(*) FROM '+schema+'.floor; COMMIT;');
   assert.equal(count,'1');
  }finally{
   sql('DROP SCHEMA IF EXISTS '+schema+' CASCADE;');
   if(roleCreated)sql('DROP ROLE IF EXISTS '+role+';');
  }
 });
}


test('floor binding never invokes protected minimum checkpoint getter',()=>{
 const x=setupBinding();let calls=0;
 Object.defineProperty(x.witnessedCheckpoint,'minimumCheckpointSequence',{get(){
  calls++;throw Error('hostile minimum sequence getter');
 }});
 denied(x,'INVALID_FLOOR_EVIDENCE');
 assert.equal(calls,0);
});

test('floor binding never invokes nested checkpoint envelope getter',()=>{
 const x=setupBinding();let calls=0;
 Object.defineProperty(x.witnessedCheckpoint,'checkpointEnvelope',{get(){
  calls++;throw Error('hostile witness envelope getter');
 }});
 denied(x,'INVALID_FLOOR_EVIDENCE');
 assert.equal(calls,0);
});

test('floor binding never invokes signed checkpoint claim getter',()=>{
 const x=setupBinding();let calls=0;
 Object.defineProperty(x.witnessedCheckpoint.checkpointEnvelope,'checkpoint',{get(){
  calls++;throw Error('hostile checkpoint claim getter');
 }});
 denied(x,'WITNESS_INVALID_CHECKPOINT');
 assert.equal(calls,0);
});

test('floor binding verifies signed checkpoint claim using one descriptor snapshot',()=>{
 const x=setupBinding();
 const claim=x.witnessedCheckpoint.checkpointEnvelope.checkpoint;
 const reads=new Map();
 x.witnessedCheckpoint.checkpointEnvelope.checkpoint=new Proxy(claim,{
  getOwnPropertyDescriptor(target,property){
   reads.set(property,(reads.get(property)||0)+1);
   return Reflect.getOwnPropertyDescriptor(target,property);
  }
 });
 const out=inspect(x);
 assert.equal(out.matched,true,JSON.stringify(out));
 for(const field of Object.keys(claim))
  assert.equal(reads.get(field),1,'checkpoint claim reread: '+field);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
});

test('floor binding changing checkpoint claim Proxy fails closed before witness check',()=>{
 const x=setupBinding();
 const claim=x.witnessedCheckpoint.checkpointEnvelope.checkpoint;
 let calls=0;
 x.witnessedCheckpoint.checkpointEnvelope.checkpoint=new Proxy(claim,{
  getOwnPropertyDescriptor(target,property){
   const descriptor=Reflect.getOwnPropertyDescriptor(target,property);
   if(property==='registryKey'){
    calls++;
    return {...descriptor,value:calls===1?'other-registry':descriptor.value};
   }
   return descriptor;
  }
 });
 denied(x,'WITNESS_INVALID_WITNESS_SIGNATURE');
 assert.equal(calls,1);
});
