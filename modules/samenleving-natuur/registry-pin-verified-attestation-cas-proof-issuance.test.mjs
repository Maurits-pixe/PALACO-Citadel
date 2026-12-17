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
import {inspectThenIssueAndAdvanceAttestationFloor as inspect} from './registry-pin-verified-attestation-cas-proof-issuance.mjs';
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
const proof=()=> 'd'.repeat(64);
function denied(x,issuer,writer,reason){
 const result=inspect(x,issuer,writer);
 assert.equal(result.evidenceAdvanced,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);
 assert.equal(result.releaseAllowed,false);
}
test('signed P-256 evidence must precede issuer and CAS writer',()=>{
 const steps=[];
 const r=inspect(advancing(),request=>{
  steps.push('issuer');assert.ok(Object.isFrozen(request));
  assert.equal(request.nextSequence,19);assert.equal(request.expectedFloorRevision,3);
  assert.match(request.nextAttestationSha256,/^[a-f0-9]{64}$/);return proof();
 },request=>{
  steps.push('writer');assert.ok(Object.isFrozen(request));
  assert.equal(request.proofMacSha256,proof());
  return 'ADVANCED_EVIDENCE_ONLY';
 });
 assert.deepEqual(steps,['issuer','writer']);
 assert.equal(r.evidenceAdvanced,true);assert.equal(r.issuerProofAccepted,true);
 assert.equal(r.authorization,'DENY');assert.equal(r.trust,'NOT_ESTABLISHED');
});
test('forged P-256 signature cannot reach issuer or writer',()=>{
 const x=advancing();
 x.signedAttestation.attestation.signatureBase64Url=
  sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 let calls=0;
 denied(x,()=>{calls++;return proof();},()=>{calls++;return 'ADVANCED_EVIDENCE_ONLY';},
  'ATTESTATION_INVALID_ATTESTATION_SIGNATURE');
 assert.equal(calls,0);
});
test('altered PostgreSQL record cannot reach issuer or writer',()=>{
 const x=advancing();
 x.signedAttestation.commitEvidence.committedReadback.floorRevision=8;
 let calls=0;
 denied(x,()=>{calls++;return proof();},()=>{calls++;return 'ADVANCED_EVIDENCE_ONLY';},
  'ATTESTATION_ATTESTED_COMMIT_EVIDENCE_MISMATCH');
 assert.equal(calls,0);
});
test('wrong pinned attestor cannot reach issuer',()=>{
 const x=advancing();x.floorSnapshot.attestorFingerprint=fp(attacker);
 let calls=0;
 denied(x,()=>{calls++;return proof();},()=>{calls++;return 'ADVANCED_EVIDENCE_ONLY';},
  'FLOOR_ATTESTOR_PIN_MISMATCH');assert.equal(calls,0);
});
test('old sequence never reaches issuer',()=>{
 const x=advancing();x.floorSnapshot.sequence=19;
 let calls=0;
 denied(x,()=>{calls++;return proof();},()=>{calls++;return 'ADVANCED_EVIDENCE_ONLY';},
  'FLOOR_SEQUENCE_ROLLBACK_OR_REPLAY');assert.equal(calls,0);
});
test('missing issuer or writer fails closed',()=>{
 denied(advancing(),undefined,()=> 'ADVANCED_EVIDENCE_ONLY','MISSING_CAPABILITY');
 denied(advancing(),()=>proof(),undefined,'MISSING_CAPABILITY');
});
test('invalid HMAC from issuer never reaches writer',()=>{
 let called=0;
 denied(advancing(),()=> 'not-a-mac',()=>{called++;return 'ADVANCED_EVIDENCE_ONLY';},
  'INVALID_ISSUED_PROOF');assert.equal(called,0);
});
test('asynchronous issuer never reaches writer',()=>{
 let called=0;
 denied(advancing(),()=>Promise.resolve(proof()),
  ()=>{called++;return 'ADVANCED_EVIDENCE_ONLY';},
  'INVALID_ISSUED_PROOF');assert.equal(called,0);
});
test('writer rejects forgery without successful evidence report',()=>{
 denied(advancing(),()=>proof(),()=> 'DENY_MAC_MISMATCH','WRITER_MAC_MISMATCH');
});
test('writer refuses same sequence fork',()=>{
 denied(advancing(),()=>proof(),()=> 'DENY_SEQUENCE_FORK','ATTESTATION_SEQUENCE_FORK');
});
test('writer refuses stale concurrent predecessor',()=>{
 denied(advancing(),()=>proof(),()=> 'DENY_STALE_PREDECESSOR','STALE_CONCURRENT_PREDECESSOR');
});
test('writer refuses exact replay',()=>{
 denied(advancing(),()=>proof(),()=> 'DENY_REPLAY','FLOOR_REPLAY');
});
test('unknown writer state fails closed',()=>{
 denied(advancing(),()=>proof(),()=> 'PENDING','FLOOR_COMMIT_NOT_CONFIRMED');
});
test('asynchronous writer cannot claim committed evidence',()=>{
 denied(advancing(),()=>proof(),()=>Promise.resolve('ADVANCED_EVIDENCE_ONLY'),
  'ASYNCHRONOUS_WRITER');
});
test('issuer exception fails closed before writer',()=>{
 let called=0;
 denied(advancing(),()=>{throw Error('offline issuer');},
  ()=>{called++;return 'ADVANCED_EVIDENCE_ONLY';},
  'ISSUER_OR_WRITER_FAILURE');assert.equal(called,0);
});
test('writer exception fails closed',()=>{
 denied(advancing(),()=>proof(),()=>{throw Error('offline DB');},
  'ISSUER_OR_WRITER_FAILURE');
});
test('persistent CAS accepts once and rejects repeat',()=>{
 let current=18,revision=3;
 const cas=request=>{
  if(request.priorSequence!==current||request.expectedFloorRevision!==revision)
   return 'DENY_STALE_PREDECESSOR';
  current=request.nextSequence;revision++;return 'ADVANCED_EVIDENCE_ONLY';
 };
 const input=advancing();
 assert.equal(inspect(input,()=>proof(),cas).evidenceAdvanced,true);
 denied(input,()=>proof(),cas,'STALE_CONCURRENT_PREDECESSOR');
});
