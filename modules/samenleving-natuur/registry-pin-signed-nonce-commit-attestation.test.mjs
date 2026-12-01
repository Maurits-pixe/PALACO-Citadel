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
import {inspectSignedNonceCommitAttestation as inspect,SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA as ATTEST} from './registry-pin-signed-nonce-commit-attestation.mjs';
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
function denied(x,reason){
 const result=inspect(x);assert.equal(result.attestationVerified,false,JSON.stringify(result));
 assert.equal(result.reason,reason);assert.equal(result.authorization,'DENY');
 assert.equal(result.stateChanged,false);assert.equal(result.executionAllowed,false);
}
test('distinct signed attestor binds commit receipt and row but never authorizes',()=>{
 const result=inspect(signedEvidence());
 assert.equal(result.attestationVerified,true,JSON.stringify(result));
 assert.equal(result.transactionId,221);assert.equal(result.attestationSequence,19);
 assert.equal(result.trust,'NOT_ESTABLISHED');assert.equal(result.authorization,'DENY');
 assert.equal(result.releaseAllowed,false);
});
test('attestor identity pin mismatch denied',()=>{
 const x=signedEvidence();x.expectedAttestorId='other-attestor';
 denied(x,'ATTESTOR_PIN_MISMATCH');
});
test('attestor fingerprint pin mismatch denied',()=>{
 const x=signedEvidence();x.expectedAttestorFingerprint=fp(attacker);
 denied(x,'ATTESTOR_PIN_MISMATCH');
});
test('substituted attestor public key denied',()=>{
 const x=signedEvidence();x.attestation.attestorPublicJwk=jwk(attacker);
 denied(x,'ATTESTOR_KEY_SUBSTITUTION');
});
test('forged signature denied',()=>{
 const x=signedEvidence();x.attestation.signatureBase64Url=
  sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 denied(x,'INVALID_ATTESTATION_SIGNATURE');
});
test('attestation sequence rollback denied',()=>{
 const x=signedEvidence();x.minimumAttestationSequence=20;
 denied(x,'ATTESTATION_SEQUENCE_ROLLBACK');
});
test('attestation claim nonce replacement denied',()=>{
 const x=signedEvidence();x.attestation.claim.nonceSha256='e'.repeat(64);
 denied(x,'ATTESTED_COMMIT_EVIDENCE_MISMATCH');
});
test('attestation transaction substitution denied',()=>{
 const x=signedEvidence();x.attestation.claim.transactionId=222;
 denied(x,'ATTESTED_COMMIT_EVIDENCE_MISMATCH');
});
test('changed committed row invalidates attested row digest',()=>{
 const x=signedEvidence();x.commitEvidence.committedReadback.floorRevision=8;
 denied(x,'ATTESTED_COMMIT_EVIDENCE_MISMATCH');
});
test('changed receipt invalidates attested receipt digest',()=>{
 const x=signedEvidence();x.commitEvidence.receipt.challengeDigest='e'.repeat(64);
 denied(x,'ATTESTED_COMMIT_EVIDENCE_MISMATCH');
});
test('recomputed digest with unmodified signature denied',()=>{
 const x=signedEvidence();x.commitEvidence.committedReadback.floorRevision=8;
 x.attestation.claim.committedRowSha256=dig(x.commitEvidence.committedReadback);
 denied(x,'COMMIT_COMMITTED_ROW_MISMATCH');
});
test('forged underlying challenge denied',()=>{
 const x=signedEvidence();x.commitEvidence.signedChallenge.challengeAttestation.signatureBase64Url=
  sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 denied(x,'COMMIT_CHALLENGE_INVALID_CHALLENGE_SIGNATURE');
});
test('attestor must not reuse witness signing key',()=>{
 const x=signedEvidence();
 x.expectedAttestorFingerprint=x.commitEvidence.signedChallenge.signedFloorReader
  .checkpointBinding.witnessedCheckpoint.expectedWitnessFingerprint;
 x.attestation.attestorFingerprint=x.expectedAttestorFingerprint;
 denied(x,'REUSED_ATTESTOR_SIGNING_KEY');
});
test('missing attestor key fails closed',()=>{
 const x=signedEvidence();delete x.attestation.attestorPublicJwk;
 denied(x,'INVALID_ATTESTATION');
});
test('added fields fail closed',()=>{
 const x=signedEvidence();x.attestation.unexpected='extra';
 denied(x,'INVALID_ATTESTATION');
});
test('accessor-bearing input is rejected without running getter',()=>{
 const x=signedEvidence();let count=0;
 Object.defineProperty(x.attestation.claim,'transactionId',{
  get(){count++;throw Error('accessor');}});
 denied(x,'INVALID_ATTESTATION');assert.equal(count,0);
});

if(process.env.CITADEL_EPHEMERAL_CI_ONLY==='1'){
 test('signed claim matches separately committed PostgreSQL receipt readback',()=>{
  assert.equal(process.env.PGHOST,'127.0.0.1');
  assert.equal(process.env.PGPORT,'5432');
  assert.equal(process.env.PGDATABASE,'postgres');
  assert.equal(process.env.PGUSER,'postgres');
  const schema='citadel_signed_attest_ci';
  function sql(statement){
   const r=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],
    {input:statement,encoding:'utf8',timeout:15000});
   assert.equal(r.status,0,r.stderr);return r.stdout.trim();
  }
  const x=signedEvidence(),v=x.commitEvidence.committedReadback;
  try{
   sql('CREATE SCHEMA '+schema+'; CREATE TABLE '+schema+'.consumed ('+
    'nonce_sha256 char(64) PRIMARY KEY,registry_key text NOT NULL,'+
    'checkpoint_sequence bigint NOT NULL,floor_revision bigint NOT NULL,'+
    'roster_sha256 char(64) NOT NULL,reader_fingerprint char(64) NOT NULL,'+
    'challenge_digest char(64) NOT NULL,transaction_id bigint NOT NULL);');
   sql('BEGIN; INSERT INTO '+schema+'.consumed VALUES ('+
    "'"+v.nonceSha256+"','"+v.registryKey+"',"+v.checkpointSequence+','+
    v.floorRevision+",'"+v.rosterSha256+"','"+v.readerFingerprint+"','"+
    v.challengeDigest+"',"+v.transactionId+'); COMMIT;');
   function committed(){
    const raw=sql('BEGIN READ ONLY; SELECT row_to_json(f)::text FROM ('+
     'SELECT nonce_sha256 AS "nonceSha256",registry_key AS "registryKey",'+
     'checkpoint_sequence AS "checkpointSequence",floor_revision AS "floorRevision",'+
     'roster_sha256 AS "rosterSha256",reader_fingerprint AS "readerFingerprint",'+
     'challenge_digest AS "challengeDigest",transaction_id AS "transactionId"'+
     ' FROM '+schema+".consumed WHERE nonce_sha256='"+nonce+"'"+
     ') f; COMMIT;');
    assert.ok(raw,'missing committed evidence');return JSON.parse(raw);
   }
   x.commitEvidence.committedReadback=committed();
   assert.equal(inspect(x).attestationVerified,true);
   sql('BEGIN; UPDATE '+schema+".consumed SET challenge_digest=repeat('e',64); COMMIT;");
   x.commitEvidence.committedReadback=committed();
   denied(x,'ATTESTED_COMMIT_EVIDENCE_MISMATCH');
   sql('BEGIN; UPDATE '+schema+'.consumed SET transaction_id=222; COMMIT;');
   x.commitEvidence.committedReadback=committed();
   denied(x,'ATTESTED_COMMIT_EVIDENCE_MISMATCH');
  }finally{sql('DROP SCHEMA IF EXISTS '+schema+' CASCADE;');}
 });
}
