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
import {inspectThenAdvanceAttestationFloor} from './registry-pin-verified-attestation-floor-advance.mjs';
import {inspectThenMintReverifiedCasProof as inspect} from './registry-pin-issuer-reverified-cas-proof.mjs';
import {inspectThenIssueAndAdvanceAttestationFloor} from './registry-pin-verified-attestation-cas-proof-issuance.mjs';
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
function issuerInput(){
 const x=advancing();
 let request;
 const v=inspectThenAdvanceAttestationFloor(x,r=>{request=r;return 'ADVANCED_EVIDENCE_ONLY';});
 assert.equal(v.floorAdvanced,true,JSON.stringify(v));
 return {...x,casRequest:{...request}};
}
const proof=()=> 'e'.repeat(64);
function denied(x,mint,reason){
 const result=inspect(x,mint);
 assert.equal(result.proofIssued,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.releaseAllowed,false);
}
test('issuer independently verifies P-256 chain before minting a MAC',()=>{
 const x=issuerInput();let called=0;
 const r=inspect(x,request=>{
  called++;assert.ok(Object.isFrozen(request));assert.equal(request.nextSequence,19);
  assert.equal(request.registryKey,'citadel-draft');return proof();
 });
 assert.equal(called,1);assert.equal(r.proofIssued,true);
 assert.equal(r.proofMacSha256,proof());assert.equal(r.authorization,'DENY');
 assert.equal(r.trust,'NOT_ESTABLISHED');
});
test('issuer rejects forged attestor signature without mint call',()=>{
 const x=issuerInput();
 x.signedAttestation.attestation.signatureBase64Url=
  sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 let called=0;
 denied(x,()=>{called++;return proof();},'ATTESTATION_INVALID_ATTESTATION_SIGNATURE');
 assert.equal(called,0);
});
test('issuer rejects changed DB record without mint call',()=>{
 const x=issuerInput();x.signedAttestation.commitEvidence.committedReadback.floorRevision=8;
 let called=0;
 denied(x,()=>{called++;return proof();},'ATTESTATION_ATTESTED_COMMIT_EVIDENCE_MISMATCH');
 assert.equal(called,0);
});
test('issuer refuses wrong attestor pin',()=>{
 const x=issuerInput();x.floorSnapshot.attestorFingerprint=fp(attacker);
 denied(x,()=>{throw Error('must not mint');},'FLOOR_ATTESTOR_PIN_MISMATCH');
});
test('issuer refuses replayed attestation sequence',()=>{
 const x=issuerInput();x.floorSnapshot.sequence=19;
 denied(x,()=>{throw Error('must not mint');},'FLOOR_SEQUENCE_ROLLBACK_OR_REPLAY');
});
test('issuer refuses sequence gaps',()=>{
 const x=issuerInput();x.floorSnapshot.sequence=17;
 denied(x,()=>{throw Error('must not mint');},'FLOOR_SEQUENCE_GAP');
});
test('issuer refuses stale floor revision',()=>{
 const x=issuerInput();x.expectedFloorRevision=4;
 denied(x,()=>{throw Error('must not mint');},'FLOOR_REVISION_MISMATCH');
});
test('issuer refuses a changed proposed CAS digest',()=>{
 const x=issuerInput();x.casRequest.nextAttestationSha256='f'.repeat(64);
 let calls=0;
 denied(x,()=>{calls++;return proof();},'CAS_REQUEST_MISMATCH');
 assert.equal(calls,0);
});
test('issuer refuses changed predecessor hash',()=>{
 const x=issuerInput();x.casRequest.priorAttestationSha256='f'.repeat(64);
 denied(x,()=>{throw Error('must not mint');},'CAS_REQUEST_MISMATCH');
});
test('issuer refuses changed predecessor revision',()=>{
 const x=issuerInput();x.casRequest.expectedFloorRevision=4;
 denied(x,()=>{throw Error('must not mint');},'CAS_REQUEST_MISMATCH');
});
test('issuer refuses changed registry even if upstream accepted',()=>{
 const x=issuerInput();x.casRequest.registryKey='other-registry';
 denied(x,()=>{throw Error('must not mint');},'CAS_REQUEST_MISMATCH');
});
test('issuer refuses unrecognized extra CAS claim field',()=>{
 const x=issuerInput();x.casRequest.adminOverride=true;
 denied(x,()=>{throw Error('must not mint');},'INVALID_ISSUER_REQUEST');
});
test('issuer refuses accessor-bearing request without evaluating getter',()=>{
 const x=issuerInput();let calls=0;
 Object.defineProperty(x.casRequest,'nextSequence',{get(){calls++;throw Error('trap');}});
 denied(x,()=>{throw Error('must not mint');},'INVALID_ISSUER_REQUEST');
 assert.equal(calls,0);
});
test('issuer refuses missing mint capability',()=>{
 denied(issuerInput(),null,'MISSING_ISSUER_CAPABILITY');
});
test('issuer refuses invalid proof length',()=>{
 denied(issuerInput(),()=> 'not-proof','INVALID_ISSUED_PROOF');
});
test('issuer refuses asynchronous proof issuance',()=>{
 denied(issuerInput(),()=>Promise.resolve(proof()),'INVALID_ISSUED_PROOF');
});
test('issuer fails closed on minting exception',()=>{
 denied(issuerInput(),()=>{throw Error('issuer secret locked');},'ISSUER_FAILURE');
});
test('upstream and issuer re-verification agree on exact CAS request',()=>{
 const x=advancing();let minted=0,written=0;
 const result=inspectThenIssueAndAdvanceAttestationFloor(x,request=>{
  const issuerResult=inspect({...x,casRequest:{...request}},()=>{
   minted++;return proof();
  });
  assert.equal(issuerResult.proofIssued,true,JSON.stringify(issuerResult));
  return issuerResult.proofMacSha256;
 },request=>{
  written++;assert.equal(request.proofMacSha256,proof());
  return 'ADVANCED_EVIDENCE_ONLY';
 });
 assert.equal(result.evidenceAdvanced,true);assert.equal(minted,1);
 assert.equal(written,1);assert.equal(result.authorization,'DENY');
});
test('issuer refuses mutated attestation between upstream check and mint',()=>{
 const x=advancing();let minted=0,written=0;
 const result=inspectThenIssueAndAdvanceAttestationFloor(x,request=>{
  x.signedAttestation.attestation.signatureBase64Url=
   sign('sha256',Buffer.from('tampered'),attacker.privateKey).toString('base64url');
  const issuerResult=inspect({...x,casRequest:{...request}},()=>{
   minted++;return proof();
  });
  assert.equal(issuerResult.proofIssued,false);
  return issuerResult.proofMacSha256;
 },()=>{written++;return 'ADVANCED_EVIDENCE_ONLY';});
 assert.equal(result.evidenceAdvanced,false);assert.equal(minted,0);
 assert.equal(written,0);assert.equal(result.authorization,'DENY');
});
