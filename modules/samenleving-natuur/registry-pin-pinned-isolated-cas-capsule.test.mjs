import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,verify,createPublicKey} from 'node:crypto';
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
import {inspectPinnedIsolatedCasCapsule as inspect} from './registry-pin-pinned-isolated-cas-capsule.mjs';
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
const ISSUER='modules/samenleving-natuur/registry-pin-isolated-cas-issuer-ci.mjs';
function child(x,env={}){
 const r=spawnSync(process.execPath,[ISSUER],{encoding:'utf8',timeout:15000,
  maxBuffer:1024*1024,input:JSON.stringify({schema:
   'palaco-citadel-isolated-cas-issuer-request-ci-v1',evidence:x}),
  env:{...process.env,CITADEL_EPHEMERAL_CI_ONLY:'1',
   CITADEL_ISOLATED_ISSUER_CI_ONLY:'1',...env}});
 assert.equal(r.status,0,r.stderr);
 return JSON.parse(r.stdout);
}
function deniedChild(x,reason){
 const result=child(x);assert.equal(result.state,'DENY',JSON.stringify(result));
 assert.equal(result.reason,reason);assert.equal(result.authorization,'DENY');
}

function pinned(){
 const x=issuerInput(),envelope=child(x);
 assert.equal(envelope.state,'ISSUED_EVIDENCE_ONLY');
 return {envelope,expectedIssuerFingerprint:envelope.capsule.issuerFingerprint,
  expectedCasRequest:{...x.casRequest}};
}
function accept(){
 const seen=new Set();
 return receipt=>{
  assert.ok(Object.isFrozen(receipt));
  if(seen.has(receipt.capsuleSha256))return 'DENY_REPLAY';
  seen.add(receipt.capsuleSha256);return 'RECORDED_EVIDENCE_ONLY';
 };
}
function reject(x,reason,guard=()=>{throw Error('MUST_NOT_RECORD');}){
 const result=inspect(x,guard);
 assert.equal(result.capsuleVerified,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);
}
test('pinned real child-process issuer signature and CAS request recorded evidence-only',()=>{
 const x=pinned(),result=inspect(x,accept());
 assert.equal(result.capsuleVerified,true,JSON.stringify(result));
 assert.equal(result.recorded,true);
 assert.match(result.capsuleSha256,/^[a-f0-9]{64}$/);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.trust,'NOT_ESTABLISHED');
});
test('capsule replay is rejected by supplied stateful recorder',()=>{
 const x=pinned(),recorder=accept();
 assert.equal(inspect(x,recorder).capsuleVerified,true);
 reject(x,'CAPSULE_REPLAY',recorder);
});
test('unexpected writer state is never claimed as recorded',()=>{
 reject(pinned(),'RECORD_NOT_CONFIRMED',()=> 'PENDING');
});
test('async recorder result is not claimed as committed',()=>{
 reject(pinned(),'RECORD_NOT_CONFIRMED',()=>Promise.resolve('RECORDED_EVIDENCE_ONLY'));
});
test('missing recorder denies even correct signature',()=>{
 reject(pinned(),'MISSING_REPLAY_GUARD',undefined);
});
test('different issuer public key cannot replace pinned issuer',()=>{
 const x=pinned(),other=pinned();
 x.envelope.issuerPublicJwk=other.envelope.issuerPublicJwk;
 reject(x,'ISSUER_KEY_SUBSTITUTION');
});
test('different issuer fingerprint denied',()=>{
 const x=pinned();x.expectedIssuerFingerprint='f'.repeat(64);
 reject(x,'ISSUER_PIN_MISMATCH');
});
test('changed capsule CAS sequence rejected before replay guard',()=>{
 const x=pinned();x.envelope.capsule.casRequest.nextSequence=900;
 reject(x,'CAS_REQUEST_MISMATCH');
});
test('changed expected predecessor hash rejected before replay guard',()=>{
 const x=pinned();x.expectedCasRequest.priorAttestationSha256='f'.repeat(64);
 reject(x,'CAS_REQUEST_MISMATCH');
});
test('changed signed proof MAC invalidates capsule signature',()=>{
 const x=pinned();x.envelope.capsule.proofMacSha256='f'.repeat(64);
 reject(x,'INVALID_CAPSULE_SIGNATURE');
});
test('changed issuer signature rejected',()=>{
 const x=pinned();x.envelope.signatureBase64Url=
  sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 reject(x,'INVALID_CAPSULE_SIGNATURE');
});
test('changed capsule issuer fingerprint violates pin',()=>{
 const x=pinned();x.envelope.capsule.issuerFingerprint='f'.repeat(64);
 reject(x,'ISSUER_PIN_MISMATCH');
});
test('untrusted extra field rejected',()=>{
 const x=pinned();x.envelope.capsule.releaseAllowed=true;
 reject(x,'INVALID_CAPSULE');
});
test('accessor cannot be executed in untrusted capsule',()=>{
 const x=pinned();let called=0;
 Object.defineProperty(x.envelope.capsule,'proofMacSha256',{
  get(){called++;throw Error('trap');}});
 reject(x,'INVALID_CAPSULE');assert.equal(called,0);
});
test('malformed public JWK rejected',()=>{
 const x=pinned();x.envelope.issuerPublicJwk.x='invalid';
 reject(x,'INVALID_CAPSULE');
});
test('unrecognized status or authority rejected',()=>{
 const x=pinned();x.envelope.authorization='ALLOW';
 reject(x,'INVALID_CAPSULE');
});
test('recorder exception fails closed',()=>{
 const x=pinned();reject(x,'MALFORMED_UNTRUSTED_CAPSULE',
 ()=>{throw Error('storage offline');});
});
