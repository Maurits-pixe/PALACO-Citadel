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
import {inspectThenConsumeFloorReaderNonce as inspect} from './registry-pin-verified-nonce-consumption.mjs';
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

function denied(x,consumer,reason){
 const result=inspect(x,consumer);
 assert.equal(result.consumed,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);
}
test('valid signed challenge consumes evidence but cannot authorize actions',()=>{
 let called=0;
 const x=challenged();
 const out=inspect(x,record=>{
  called++;assert.equal(record.nonceSha256,nonce);
  assert.equal(record.registryKey,'citadel-draft');
  assert.equal(record.floorRevision,7);
  assert.match(record.challengeDigest,/^[0-9a-f]{64}$/);
  assert.ok(Object.isFrozen(record));
  return 'CONSUMED_EVIDENCE_ONLY';
 });
 assert.equal(called,1);
 assert.equal(out.consumed,true);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
});
test('invalid nonce is denied before any DB consumer call',()=>{
 const x=challenged();x.expectedRequestNonceSha256='e'.repeat(64);
 let calls=0;
 denied(x,()=>{calls++;return 'CONSUMED_EVIDENCE_ONLY';},'CHALLENGE_CHALLENGE_NONCE_MISMATCH');
 assert.equal(calls,0);
});
test('forged signature cannot enter atomic consumer',()=>{
 const x=challenged();x.challengeAttestation.signatureBase64Url=
 sign('sha256',Buffer.from('fake'),attacker.privateKey).toString('base64url');
 let calls=0;
 denied(x,()=>{calls++;return 'CONSUMED_EVIDENCE_ONLY';},'CHALLENGE_INVALID_CHALLENGE_SIGNATURE');
 assert.equal(calls,0);
});
test('wrong reader cannot consume nonce',()=>{
 const x=challenged();x.signedFloorReader.expectedReaderId='other-reader';
 let calls=0;
 denied(x,()=>{calls++;return 'CONSUMED_EVIDENCE_ONLY';},'CHALLENGE_CHALLENGE_READER_EVIDENCE_CONFLICT');
 assert.equal(calls,0);
});
test('missing consumer fails closed',()=>{
 denied(challenged(),undefined,'NO_ATOMIC_CONSUMER');
});
test('consumer replay denial fails closed',()=>{
 denied(challenged(),()=> 'DENY_NONCE_REPLAY','NONCE_REPLAY');
});
test('unknown outcome cannot claim nonce consumption',()=>{
 denied(challenged(),()=> 'UNCHANGED','CONSUMPTION_NOT_CONFIRMED');
});
test('asynchronous consumer is not considered committed',()=>{
 denied(challenged(),()=>Promise.resolve('CONSUMED_EVIDENCE_ONLY'),'CONSUMPTION_NOT_CONFIRMED');
});
test('DB errors fail closed',()=>{
 denied(challenged(),()=>{throw Error('db unavailable');},'CONSUMPTION_FAILURE');
});
test('same challenge cannot consume twice with persistent consumer',()=>{
 const seen=new Set(),x=challenged();
 const consumer=v=>{
  if(seen.has(v.nonceSha256))return 'DENY_NONCE_REPLAY';
  seen.add(v.nonceSha256);return 'CONSUMED_EVIDENCE_ONLY';
 };
 assert.equal(inspect(x,consumer).consumed,true);
 denied(x,consumer,'NONCE_REPLAY');
});
test('different nonce challenge must be independently signed',()=>{
 const x=challenged();x.expectedRequestNonceSha256='e'.repeat(64);
 denied(x,()=> 'CONSUMED_EVIDENCE_ONLY','CHALLENGE_CHALLENGE_NONCE_MISMATCH');
});
if(process.env.CITADEL_EPHEMERAL_CI_ONLY==='1'){
 test('isolated PostgreSQL records verified challenge once and rejects replay',()=>{
  assert.equal(process.env.PGHOST,'127.0.0.1');
  assert.equal(process.env.PGPORT,'5432');
  assert.equal(process.env.PGDATABASE,'postgres');
  assert.equal(process.env.PGUSER,'postgres');
  const schema='citadel_verified_consume_ci';
  function sql(statement){
   const r=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],
    {input:statement,encoding:'utf8',timeout:15000});
   assert.equal(r.status,0,r.stderr);
   return r.stdout.trim();
  }
  try{
   sql('CREATE SCHEMA '+schema+'; CREATE TABLE '+schema+'.consumed ('+
     'nonce_sha256 char(64) PRIMARY KEY,registry_key text NOT NULL,'+
     'checkpoint_sequence bigint NOT NULL,floor_revision bigint NOT NULL,'+
     'roster_sha256 char(64) NOT NULL,reader_fingerprint char(64) NOT NULL,'+
     'challenge_digest char(64) NOT NULL);');
   const consumer=value=>{
    const params=[value.nonceSha256,value.registryKey,value.checkpointSequence,
      value.floorRevision,value.rosterSha256,value.readerFingerprint,value.challengeDigest];
    assert.match(params[0],/^[0-9a-f]{64}$/);
    assert.match(params[1],/^[a-z0-9-]{3,80}$/);
    for(const n of [params[2],params[3]])assert.ok(Number.isSafeInteger(n)&&n>0);
    for(const h of params.slice(4))assert.match(h,/^[0-9a-f]{64}$/);
    const statement='INSERT INTO '+schema+'.consumed VALUES ('+
     "'"+params[0]+"','"+params[1]+"',"+params[2]+','+params[3]+','+
     params.slice(4).map(h=>"'"+h+"'").join(',')+
     ') ON CONFLICT(nonce_sha256) DO NOTHING RETURNING nonce_sha256;';
    return sql(statement)===params[0]?'CONSUMED_EVIDENCE_ONLY':'DENY_NONCE_REPLAY';
   };
   const challenge=challenged();
   assert.equal(inspect(challenge,consumer).consumed,true);
   denied(challenge,consumer,'NONCE_REPLAY');
   const tampered=challenged();
   tampered.challengeAttestation.signatureBase64Url='invalid';
   denied(tampered,consumer,'CHALLENGE_INVALID_CHALLENGE');
   assert.equal(sql('BEGIN READ ONLY; SELECT count(*) FROM '+schema+
    '.consumed; COMMIT;'),'1');
  }finally{
   sql('DROP SCHEMA IF EXISTS '+schema+' CASCADE;');
  }
 });
}
