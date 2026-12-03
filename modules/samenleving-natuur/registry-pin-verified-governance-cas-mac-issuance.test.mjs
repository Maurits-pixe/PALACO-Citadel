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
import {SIGNED_ISSUER_TRUST_CHECKPOINT_SCHEMA as TRUST} from './registry-pin-signed-issuer-trust-checkpoint.mjs';
import {inspectThenIssueVerifiedGovernanceCasMac as inspect} from './registry-pin-verified-governance-cas-mac-issuance.mjs';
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

const proof=()=> 'd'.repeat(64);
function issue(input=signedInput(),record=accept(),issuer=proof){
 return inspect(input,record,issuer);
}
function deniedIssue(input,reason,record=accept(),issuer=proof){
 const result=inspect(input,record,issuer);
 assert.equal(result.proofIssued,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.releaseAllowed,false);
}
test('signed governance and capsule recorded before proof mint with immutable transition',()=>{
 const steps=[];
 const out=issue(signedInput(),receipt=>{
  steps.push('record');
  assert.ok(Object.isFrozen(receipt));
  return 'RECORDED_EVIDENCE_ONLY';
 },transition=>{
  steps.push('issue');assert.ok(Object.isFrozen(transition));
  assert.equal(transition.issuerId,'issuer-east');
  assert.equal(transition.keyVersion,2);
  assert.equal(transition.checkpointSequence,9);
  assert.equal(transition.previousCheckpointSequence,8);
  assert.equal(transition.revoked,false);
  assert.match(transition.checkpointSha256,/^[a-f0-9]{64}$/);
  assert.match(transition.capsuleSha256,/^[a-f0-9]{64}$/);
  return proof();
 });
 assert.deepEqual(steps,['record','issue']);
 assert.equal(out.proofIssued,true);
 assert.equal(out.checkpointRecorded,true);
 assert.equal(out.proofMacSha256,proof());
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
});
test('forged governance signature never mints a proof',()=>{
 const x=signedInput();x.checkpoint.signatureBase64Url=
  sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 let calls=0;
 deniedIssue(x,'CHECKPOINT_INVALID_CHECKPOINT_SIGNATURE',
  ()=>{calls++;return 'RECORDED_EVIDENCE_ONLY';},
  ()=>{calls++;return proof();});
 assert.equal(calls,0);
});
test('revoked governance checkpoint never records or mints',()=>{
 const x=signedInput();
 x.checkpoint.claim.revoked=true;
 x.checkpoint=signedCheckpoint(x.checkpoint.claim);
 let calls=0;
 deniedIssue(x,'CHECKPOINT_ISSUER_REVOKED',
  ()=>{calls++;return 'RECORDED_EVIDENCE_ONLY';},
  ()=>{calls++;return proof();});
 assert.equal(calls,0);
});
test('stale checkpoint floor never reaches issuer',()=>{
 const x=signedInput();x.minimumCheckpointSequence=10;
 deniedIssue(x,'CHECKPOINT_CHECKPOINT_ROLLBACK',
  ()=>{throw Error('must not record');},()=>{throw Error('must not mint');});
});
test('different governor fingerprint never reaches issuer',()=>{
 const x=signedInput();x.expectedGovernanceFingerprint='f'.repeat(64);
 deniedIssue(x,'CHECKPOINT_GOVERNANCE_PIN_MISMATCH',
  ()=>{throw Error('must not record');},()=>{throw Error('must not mint');});
});
test('divergent predecessor never reaches issuer',()=>{
 const x=signedInput();x.expectedPreviousCheckpointSha256='f'.repeat(64);
 deniedIssue(x,'CHECKPOINT_CHECKPOINT_PREDECESSOR_MISMATCH',
  ()=>{throw Error('must not record');},()=>{throw Error('must not mint');});
});
test('modified isolated issuer proof does not reach callback',()=>{
 const x=signedInput();x.envelope.capsule.proofMacSha256='f'.repeat(64);
 deniedIssue(x,'CHECKPOINT_CAPSULE_INVALID_CAPSULE_SIGNATURE',
  ()=>{throw Error('must not record');},()=>{throw Error('must not mint');});
});
test('modified capsule CAS request does not reach callback',()=>{
 const x=signedInput();x.expectedCasRequest.nextSequence=900;
 deniedIssue(x,'CHECKPOINT_CAPSULE_CAS_REQUEST_MISMATCH',
  ()=>{throw Error('must not record');},()=>{throw Error('must not mint');});
});
test('duplicate checkpoint receipt prevents another issuance',()=>{
 const x=signedInput(),record=accept();
 assert.equal(issue(x,record).proofIssued,true);
 deniedIssue(x,'CHECKPOINT_CAPSULE_CAPSULE_REPLAY',record);
});
test('async recording cannot issue a proof',()=>{
 const x=signedInput();
 deniedIssue(x,'ASYNC_RECORDING',()=>Promise.resolve('RECORDED_EVIDENCE_ONLY'),
  ()=>{throw Error('must not mint');});
});
test('unconfirmed recording cannot issue a proof',()=>{
 deniedIssue(signedInput(),'CHECKPOINT_CAPSULE_RECORD_NOT_CONFIRMED',
  ()=> 'PENDING',()=>{throw Error('must not mint');});
});
test('missing issuer capability fails closed',()=>{
 deniedIssue(signedInput(),'MISSING_CAPABILITY',accept(),null);
});
test('missing record capability fails closed',()=>{
 deniedIssue(signedInput(),'MISSING_CAPABILITY',null,proof);
});
test('issuer returns invalid proof and cannot claim successful issuance',()=>{
 deniedIssue(signedInput(),'INVALID_ISSUED_PROOF',accept(),()=> 'wrong');
});
test('async issuer cannot claim successful issuance',()=>{
 deniedIssue(signedInput(),'INVALID_ISSUED_PROOF',accept(),
  ()=>Promise.resolve(proof()));
});
test('issuer exception is denied',()=>{
 deniedIssue(signedInput(),'ISSUER_FAILURE',accept(),
  ()=>{throw Error('issuer offline');});
});
test('postverification callback mutation cannot change frozen issued transition',()=>{
 const x=signedInput(),originalFp=x.checkpoint.claim.issuerFingerprint;
 let transition;
 const out=issue(x,()=>{
  x.checkpoint.claim.issuerFingerprint='f'.repeat(64);
  x.checkpoint.claim.keyVersion=999;
  x.expectedGovernanceFingerprint='0'.repeat(64);
  return 'RECORDED_EVIDENCE_ONLY';
 },receipt=>{
  transition=receipt;
  return proof();
 });
 assert.equal(out.proofIssued,true);
 assert.equal(transition.issuerFingerprint,originalFp);
 assert.equal(transition.keyVersion,2);
 assert.notEqual(transition.governanceFingerprint,x.expectedGovernanceFingerprint);
 assert.ok(Object.isFrozen(transition));
 assert.equal(out.authorization,'DENY');
});
test('checkpoint claim accessor cannot be executed',()=>{
 const x=signedInput();let called=0;
 Object.defineProperty(x.checkpoint,'claim',{get(){called++;throw Error('getter');}});
 deniedIssue(x,'INVALID_CHECKPOINT_INPUT',
  ()=>{throw Error('must not record');},()=>{throw Error('must not mint');});
 assert.equal(called,0);
});
