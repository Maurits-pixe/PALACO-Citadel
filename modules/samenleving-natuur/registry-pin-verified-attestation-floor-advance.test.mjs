import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';
import {SIGNED_FLOOR_READER_SCHEMA as SCHEMA} from './registry-pin-signed-checkpoint-floor-reader.mjs';
import {FLOOR_READER_CHALLENGE_SCHEMA as CHALLENGE} from './registry-pin-floor-reader-challenge.mjs';
import {SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA as ATTEST} from './registry-pin-signed-nonce-commit-attestation.mjs';
import {inspectThenAdvanceAttestationFloor as inspect} from './registry-pin-verified-attestation-floor-advance.mjs';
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
const readerKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const readerId='floor-reader-east',databaseRole='citadel_floor_reader';
function signed(){
 const checkpointBinding=setupBinding();
 const claim={schema:SCHEMA,floorReadback:{...checkpointBinding.floorReadback},
  readerId,databaseRole,authMode:'postgres-password-login'};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-SIGNED-FLOOR-READER-V1\n'),
  Buffer.from(JSON.stringify(claim))]),readerKey.privateKey).toString('base64url');
 return {checkpointBinding,readerAttestation:{claim,
  readerPublicJwk:jwk(readerKey),readerFingerprint:fp(readerKey),signatureBase64Url},
  expectedReaderId:readerId,expectedReaderFingerprint:fp(readerKey),
  expectedDatabaseRole:databaseRole};
}
const challenger=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const nonce='f'.repeat(64);
function challenged(){
 const signedFloorReader=signed();
 const claim={schema:CHALLENGE,registryKey:'citadel-draft',
  requestNonceSha256:nonce,floorRevision:7,
  floorRosterSha256:signedFloorReader.checkpointBinding.floorReadback.rosterSha256,
  readerId, databaseRole,signedFloorReaderFingerprint:fp(readerKey)};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-FLOOR-READER-CHALLENGE-V1\n'),
  Buffer.from(JSON.stringify(claim))]),challenger.privateKey).toString('base64url');
 return {signedFloorReader,challengeAttestation:{claim,signerPublicJwk:jwk(challenger),
  signerFingerprint:fp(challenger),signatureBase64Url},
  expectedRequestNonceSha256:nonce,expectedChallengeSignerFingerprint:fp(challenger)};
}
function evidence(){
 const signedChallenge=challenged(),c=signedChallenge.challengeAttestation.claim;
 const reader=signedChallenge.signedFloorReader;
 const readback=reader.checkpointBinding.floorReadback;
 const digest=createHash('sha256').update(
  Buffer.from('PALACO-CITADEL-VERIFIED-CHALLENGE-CONSUMPTION-V1\n'))
  .update(JSON.stringify(c)).digest('hex');
 const receipt={state:'CONSUMED_EVIDENCE_ONLY',nonceSha256:nonce,
  transactionId:221,readerFingerprint:fp(readerKey),challengeDigest:digest};
 const committedReadback={nonceSha256:nonce,registryKey:'citadel-draft',
  checkpointSequence:44,floorRevision:7,rosterSha256:readback.rosterSha256,
  readerFingerprint:fp(readerKey),challengeDigest:digest,transactionId:221};
 return {signedChallenge,receipt,committedReadback,expectedTransactionId:221};
}
const attestKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attestId='commit-attestor-east';
const dig=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function signedEvidence(){
 const commitEvidence=evidence();
 const claim={schema:ATTEST,registryKey:commitEvidence.committedReadback.registryKey,
  nonceSha256:commitEvidence.receipt.nonceSha256,
  transactionId:commitEvidence.expectedTransactionId,
  receiptSha256:dig(commitEvidence.receipt),
  committedRowSha256:dig(commitEvidence.committedReadback),
  attestorId:attestId,attestationSequence:19};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-SIGNED-NONCE-COMMIT-ATTESTATION-V1\n'),
  Buffer.from(JSON.stringify(claim))]),attestKey.privateKey).toString('base64url');
 return {commitEvidence,attestation:{claim,attestorPublicJwk:jwk(attestKey),
  attestorFingerprint:fp(attestKey),signatureBase64Url},
  expectedAttestorId:attestId,expectedAttestorFingerprint:fp(attestKey),
  minimumAttestationSequence:19};
}
function advancing(){
 const signedAttestation=signedEvidence();
 const c=signedAttestation.attestation.claim;
 return {signedAttestation,floorSnapshot:{
  registryKey:c.registryKey,attestorFingerprint:fp(attestKey),
  sequence:18,attestationSha256:'b'.repeat(64),revision:3},
  expectedFloorRevision:3};
}
function denied(x,consumer,reason){
 const result=inspect(x,consumer);
 assert.equal(result.floorAdvanced,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');assert.equal(result.releaseAllowed,false);
}
test('verified P-256 attestation advances one CAS step but never authorizes',()=>{
 let called=0;
 const r=inspect(advancing(),req=>{
  called++;assert.ok(Object.isFrozen(req));assert.equal(req.priorSequence,18);
  assert.equal(req.nextSequence,19);assert.match(req.nextAttestationSha256,/^[0-9a-f]{64}$/);
  assert.equal(req.expectedFloorRevision,3);
  return 'ADVANCED_EVIDENCE_ONLY';
 });
 assert.equal(called,1);assert.equal(r.floorAdvanced,true);assert.equal(r.attestationSequence,19);
 assert.equal(r.authorization,'DENY');assert.equal(r.trust,'NOT_ESTABLISHED');
});
test('forged signature cannot invoke CAS',()=>{
 const x=advancing();
 x.signedAttestation.attestation.signatureBase64Url=
 sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 let calls=0;
 denied(x,()=>{calls++;return 'ADVANCED_EVIDENCE_ONLY';},
  'ATTESTATION_INVALID_ATTESTATION_SIGNATURE');assert.equal(calls,0);
});
test('tampered committed readback cannot invoke CAS',()=>{
 const x=advancing();x.signedAttestation.commitEvidence.committedReadback.floorRevision=8;
 let calls=0;
 denied(x,()=>{calls++;return 'ADVANCED_EVIDENCE_ONLY';},
  'ATTESTATION_ATTESTED_COMMIT_EVIDENCE_MISMATCH');assert.equal(calls,0);
});
test('wrong attestor fingerprint rejects before CAS',()=>{
 const x=advancing();x.floorSnapshot.attestorFingerprint=fp(attacker);
 denied(x,()=>{throw Error('must not call');},'FLOOR_ATTESTOR_PIN_MISMATCH');
});
test('floor registry mismatch rejects before CAS',()=>{
 const x=advancing();x.floorSnapshot.registryKey='foreign-registry';
 denied(x,()=>{throw Error('must not call');},'FLOOR_ATTESTOR_PIN_MISMATCH');
});
test('sequence rollback rejected before CAS',()=>{
 const x=advancing();x.floorSnapshot.sequence=19;
 denied(x,()=>{throw Error('must not call');},'FLOOR_SEQUENCE_ROLLBACK_OR_REPLAY');
});
test('sequence gap rejected before CAS',()=>{
 const x=advancing();x.floorSnapshot.sequence=17;
 denied(x,()=>{throw Error('must not call');},'FLOOR_SEQUENCE_GAP');
});
test('stale floor revision rejected before CAS',()=>{
 const x=advancing();x.expectedFloorRevision=4;
 denied(x,()=>{throw Error('must not call');},'FLOOR_REVISION_MISMATCH');
});
test('missing CAS fails closed',()=>{
 denied(advancing(),undefined,'MISSING_ATOMIC_CAS');
});
test('stale concurrent predecessor denied',()=>{
 denied(advancing(),()=> 'DENY_STALE_PREDECESSOR','STALE_CONCURRENT_PREDECESSOR');
});
test('same sequence conflicting fork denied',()=>{
 denied(advancing(),()=> 'DENY_SEQUENCE_FORK','ATTESTATION_SEQUENCE_FORK');
});
test('unknown outcome cannot claim commit',()=>{
 denied(advancing(),()=> 'UNKNOWN','FLOOR_COMMIT_NOT_CONFIRMED');
});
test('async CAS is never treated as committed',()=>{
 denied(advancing(),()=>Promise.resolve('ADVANCED_EVIDENCE_ONLY'),'FLOOR_COMMIT_NOT_CONFIRMED');
});
test('storage exception fails closed',()=>{
 denied(advancing(),()=>{throw Error('database closed');},'MALFORMED_OR_UNAVAILABLE_FLOOR');
});
test('snapshot getter is not evaluated',()=>{
 const x=advancing();let calls=0;
 Object.defineProperty(x.floorSnapshot,'revision',{get(){calls++;throw Error('trap');}});
 denied(x,()=>{throw Error('must not call');},'INVALID_FLOOR_SNAPSHOT');
 assert.equal(calls,0);
});
test('CAS rejects replay after one successful update',()=>{
 const x=advancing();let head=18,rev=3;
 const cas=q=>{
  if(q.priorSequence!==head||q.expectedFloorRevision!==rev)return 'DENY_STALE_PREDECESSOR';
  head=q.nextSequence;rev++;return 'ADVANCED_EVIDENCE_ONLY';
 };
 assert.equal(inspect(x,cas).floorAdvanced,true);
 denied(x,cas,'STALE_CONCURRENT_PREDECESSOR');
});

if(process.env.CITADEL_EPHEMERAL_CI_ONLY==='1'){
 test('isolated PostgreSQL floor CAS is invoked only for verified P-256 attestation',()=>{
  assert.equal(process.env.PGHOST,'127.0.0.1');
  assert.equal(process.env.PGPORT,'5432');
  assert.equal(process.env.PGDATABASE,'postgres');
  assert.equal(process.env.PGUSER,'postgres');
  const schema='citadel_verified_attest_floor_ci';
  function sql(statement){
   const r=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],
    {input:statement,encoding:'utf8',timeout:15000});
   assert.equal(r.status,0,r.stderr);return r.stdout.trim();
  }
  const input=advancing();
  try{
   sql('CREATE SCHEMA '+schema+'; CREATE TABLE '+schema+'.floor ('+
    'registry_key text NOT NULL,attestor_fingerprint char(64) NOT NULL,'+
    'sequence bigint NOT NULL,attestation_sha256 char(64) NOT NULL,'+
    'revision bigint NOT NULL,PRIMARY KEY(registry_key,attestor_fingerprint));'+
    'INSERT INTO '+schema+".floor VALUES ('citadel-draft','"+fp(attestKey)+"',18,'"+
    'b'.repeat(64)+"',3);");
   sql('CREATE FUNCTION '+schema+'.advance('+
    'p_registry text,p_attestor text,p_prior_seq bigint,p_prior_hash text,'+
    'p_expected_rev bigint,p_next_seq bigint,p_next_hash text) '+
    'RETURNS text LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $fn$ '+
    'DECLARE old_row '+schema+'.floor%ROWTYPE; BEGIN '+
    'SELECT * INTO old_row FROM '+schema+'.floor WHERE registry_key=p_registry '+
    'AND attestor_fingerprint=p_attestor FOR UPDATE; '+
    "IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ATTESTOR'; END IF; "+
    'IF old_row.sequence<>p_prior_seq OR old_row.attestation_sha256<>p_prior_hash '+
    "OR old_row.revision<>p_expected_rev THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF; "+
    'IF p_next_seq<>p_prior_seq+1 THEN RETURN '+
    "'DENY_SEQUENCE_GAP'; END IF; "+
    'UPDATE '+schema+'.floor SET sequence=p_next_seq,attestation_sha256=p_next_hash,'+
    'revision=revision+1 WHERE registry_key=p_registry AND '+
    "attestor_fingerprint=p_attestor; RETURN 'ADVANCED_EVIDENCE_ONLY'; END $fn$;");
   let dbCalls=0;
   const cas=q=>{
    dbCalls++;
    for(const v of [q.attestorFingerprint,q.priorAttestationSha256,q.nextAttestationSha256])
     assert.match(v,/^[0-9a-f]{64}$/);
    assert.match(q.registryKey,/^[a-z0-9-]{3,80}$/);
    const result=sql('SELECT '+schema+".advance('"+q.registryKey+"','"+
     q.attestorFingerprint+"',"+q.priorSequence+",'"+q.priorAttestationSha256+
     "',"+q.expectedFloorRevision+','+q.nextSequence+",'"+
     q.nextAttestationSha256+"');");
    return result;
   };
   const forged=advancing();
   forged.signedAttestation.attestation.signatureBase64Url=
    sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
   denied(forged,cas,'ATTESTATION_INVALID_ATTESTATION_SIGNATURE');
   assert.equal(dbCalls,0,'forged evidence touched PostgreSQL');
   const result=inspect(input,cas);
   assert.equal(result.floorAdvanced,true,JSON.stringify(result));
   assert.equal(dbCalls,1);
   denied(input,cas,'STALE_CONCURRENT_PREDECESSOR');
   assert.equal(dbCalls,2);
   const persisted=sql('BEGIN READ ONLY; SELECT sequence||\\'|\\'||revision||\\'|\\''+
    '||attestation_sha256 FROM '+schema+'.floor; COMMIT;');
   assert.equal(persisted,'19|4|'+result.attestationSha256);
  }finally{sql('DROP SCHEMA IF EXISTS '+schema+' CASCADE;');}
 });
}
