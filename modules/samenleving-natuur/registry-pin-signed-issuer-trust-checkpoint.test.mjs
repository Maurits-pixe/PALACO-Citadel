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
import {inspectThenMintReverifiedCasProof} from './registry-pin-issuer-reverified-cas-proof.mjs';
import {inspectThenIssueAndAdvanceAttestationFloor} from './registry-pin-verified-attestation-cas-proof-issuance.mjs';
import {inspectPinnedIsolatedCasCapsule} from './registry-pin-pinned-isolated-cas-capsule.mjs';
import {inspectThenRecordGovernancePinnedCapsule as inspect,SIGNED_ISSUER_TRUST_CHECKPOINT_SCHEMA as TRUST} from './registry-pin-signed-issuer-trust-checkpoint.mjs';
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

const govKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const CHECKPOINT_DOMAIN=Buffer.from('PALACO-CITADEL-SIGNED-ISSUER-TRUST-CHECKPOINT-V1\n');
function signedCheckpoint(claim,key=govKey){
 return {claim,governancePublicJwk:jwk(key),signatureBase64Url:sign('sha256',
  Buffer.concat([CHECKPOINT_DOMAIN,Buffer.from(JSON.stringify(claim))]),
  key.privateKey).toString('base64url')};
}
function signedInput(){
 const x=pinned();
 const claim={schema:TRUST,issuerId:'issuer-east',
  issuerFingerprint:x.envelope.capsule.issuerFingerprint,
  keyVersion:2,revoked:false,checkpointSequence:9,
  previousCheckpointSha256:'c'.repeat(64)};
 return {envelope:x.envelope,expectedCasRequest:x.expectedCasRequest,
  checkpoint:signedCheckpoint(claim),expectedIssuerId:'issuer-east',
  expectedGovernanceFingerprint:fp(govKey),minimumCheckpointSequence:9,
  minimumKeyVersion:2,expectedPreviousCheckpointSha256:'c'.repeat(64)};
}
function rejected(x,reason,recorder=()=>{throw Error('UNVERIFIED_MUST_NOT_RECORD');}){
 const r=inspect(x,recorder);
 assert.equal(r.verified,false,JSON.stringify(r));
 assert.equal(r.recorded,false);
 assert.equal(r.reason,reason);
 assert.equal(r.authorization,'DENY');
}
test('independent governance-signed issuer pin precedes capsule replay recording',()=>{
 const x=signedInput(),r=inspect(x,accept());
 assert.equal(r.verified,true,JSON.stringify(r));
 assert.equal(r.recorded,true);
 assert.match(r.checkpointSha256,/^[a-f0-9]{64}$/);
 assert.equal(r.trust,'NOT_ESTABLISHED');
 assert.equal(r.authorization,'DENY');
});
test('replay of already recorded signed capsule is denied',()=>{
 const x=signedInput(),once=accept();
 assert.equal(inspect(x,once).verified,true);
 rejected(x,'CAPSULE_CAPSULE_REPLAY',once);
});
test('modified governance claim cannot cause recording',()=>{
 const x=signedInput();x.checkpoint.claim.issuerFingerprint='a'.repeat(64);
 rejected(x,'INVALID_CHECKPOINT_SIGNATURE');
});
test('governance signer substitution without matching external pin fails',()=>{
 const x=signedInput(),imposter=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 x.checkpoint=signedCheckpoint(x.checkpoint.claim,imposter);
 rejected(x,'GOVERNANCE_PIN_MISMATCH');
});
test('caller governance pin mismatch fails closed',()=>{
 const x=signedInput();x.expectedGovernanceFingerprint='f'.repeat(64);
 rejected(x,'GOVERNANCE_PIN_MISMATCH');
});
test('revoked issuer fails before capsule recorder',()=>{
 const x=signedInput();
 x.checkpoint.claim.revoked=true;
 x.checkpoint=signedCheckpoint(x.checkpoint.claim);
 rejected(x,'ISSUER_REVOKED');
});
test('checkpoint sequence rollback fails before callback',()=>{
 const x=signedInput();x.minimumCheckpointSequence=10;
 rejected(x,'CHECKPOINT_ROLLBACK');
});
test('issuer key version rollback fails before callback',()=>{
 const x=signedInput();x.minimumKeyVersion=3;
 rejected(x,'CHECKPOINT_ROLLBACK');
});
test('checkpoint predecessor hash divergence fails before callback',()=>{
 const x=signedInput();x.expectedPreviousCheckpointSha256='f'.repeat(64);
 rejected(x,'CHECKPOINT_PREDECESSOR_MISMATCH');
});
test('issuer name mismatch fails before callback',()=>{
 const x=signedInput();x.expectedIssuerId='issuer-west';
 rejected(x,'ISSUER_ID_MISMATCH');
});
test('signed claim with a different issuer fingerprint fails capsule verification',()=>{
 const x=signedInput();x.checkpoint.claim.issuerFingerprint='f'.repeat(64);
 x.checkpoint=signedCheckpoint(x.checkpoint.claim);
 rejected(x,'CAPSULE_ISSUER_PIN_MISMATCH');
});
test('forged downstream capsule signature does not reach recorder',()=>{
 const x=signedInput();
 x.envelope.signatureBase64Url=sign('sha256',Buffer.from('forged'),
  attacker.privateKey).toString('base64url');
 rejected(x,'CAPSULE_INVALID_CAPSULE_SIGNATURE');
});
test('changed downstream proof MAC does not reach recorder',()=>{
 const x=signedInput();x.envelope.capsule.proofMacSha256='f'.repeat(64);
 rejected(x,'CAPSULE_INVALID_CAPSULE_SIGNATURE');
});
test('unexpected governance checkpoint claim field denied',()=>{
 const x=signedInput();x.checkpoint.claim.adminOverride=true;
 rejected(x,'INVALID_SIGNED_CHECKPOINT');
});
test('accessor-bearing governance envelope denied without getter execution',()=>{
 const x=signedInput();let calls=0;
 Object.defineProperty(x.checkpoint.claim,'revoked',{get(){calls++;throw Error('trap');}});
 rejected(x,'INVALID_SIGNED_CHECKPOINT');
 assert.equal(calls,0);
});
test('unverified missing recorder capability denied',()=>{
 const x=signedInput();rejected(x,'MISSING_RECORD_CAPABILITY',null);
});
test('malformed signature denied before recorder',()=>{
 const x=signedInput();x.checkpoint.signatureBase64Url='bad';
 rejected(x,'INVALID_CHECKPOINT_SIGNATURE_ENCODING');
});
test('failed replay ledger result cannot claim authorization',()=>{
 const x=signedInput();
 rejected(x,'CAPSULE_RECORD_NOT_CONFIRMED',()=> 'DENY_STALE');
});
