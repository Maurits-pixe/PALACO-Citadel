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
import {inspectThenIssueAndConsumeChallenge as inspect} from './registry-pin-verified-issuance-gate.mjs';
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
function proof(){return 'a'.repeat(64);}
function checked(x,issuer,writer,reason){
 const result=inspect(x,issuer,writer);
 assert.equal(result.evidenceConsumed,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);
 assert.equal(result.releaseAllowed,false);
}
test('verified evidence reaches issuer before writer, still DENY',()=>{
 const steps=[];
 const out=inspect(challenged(),req=>{
  steps.push('issuer');assert.ok(Object.isFrozen(req));return proof();
 },req=>{
  steps.push('writer');assert.equal(req.proofMacSha256,proof());
  assert.equal(req.registryKey,'citadel-draft');assert.ok(Object.isFrozen(req));
  return 'CONSUMED_EVIDENCE_ONLY';
 });
 assert.deepEqual(steps,['issuer','writer']);
 assert.equal(out.evidenceConsumed,true);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
});
test('forged challenge never reaches issuer or writer',()=>{
 const x=challenged();x.challengeAttestation.signatureBase64Url=
 sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 let calls=0;
 checked(x,()=>{calls++;return proof();},()=>{calls++;return 'CONSUMED_EVIDENCE_ONLY';},
  'CHALLENGE_INVALID_CHALLENGE_SIGNATURE');
 assert.equal(calls,0);
});
test('wrong nonce never reaches either capability',()=>{
 const x=challenged();x.expectedRequestNonceSha256='e'.repeat(64);
 let calls=0;
 checked(x,()=>{calls++;return proof();},()=>{calls++;return 'CONSUMED_EVIDENCE_ONLY';},
  'CHALLENGE_CHALLENGE_NONCE_MISMATCH');
 assert.equal(calls,0);
});
test('wrong reader never receives a proof',()=>{
 const x=challenged();x.signedFloorReader.expectedReaderId='other-reader';
 let calls=0;
 checked(x,()=>{calls++;return proof();},()=>{calls++;return 'CONSUMED_EVIDENCE_ONLY';},
  'CHALLENGE_CHALLENGE_READER_EVIDENCE_CONFLICT');
 assert.equal(calls,0);
});
test('missing issuer cannot write',()=>{
 let called=0;
 checked(challenged(),null,()=>{called++;return 'CONSUMED_EVIDENCE_ONLY';},
  'MISSING_CAPABILITY');assert.equal(called,0);
});
test('missing consumer cannot issue',()=>{
 let called=0;
 checked(challenged(),()=>{called++;return proof();},null,'MISSING_CAPABILITY');
 assert.equal(called,0);
});
test('invalid MAC returns denial and never reaches writer',()=>{
 let called=0;
 checked(challenged(),()=> 'untrusted',()=>{called++;return 'CONSUMED_EVIDENCE_ONLY';},
  'INVALID_ISSUED_PROOF');assert.equal(called,0);
});
test('asynchronous issuer is rejected',()=>{
 checked(challenged(),()=>Promise.resolve(proof()),()=>{throw Error('must not call');},
  'INVALID_ISSUED_PROOF');
});
test('writer rejects forged MAC, no success claimed',()=>{
 checked(challenged(),()=>proof(),()=> 'DENY_MAC_MISMATCH','COMMIT_NOT_CONFIRMED');
});
test('writer rejects reused nonce',()=>{
 checked(challenged(),()=>proof(),()=> 'DENY_NONCE_REPLAY','NONCE_REPLAY');
});
test('uncommitted writer receipt never claims success',()=>{
 checked(challenged(),()=>proof(),()=> 'PENDING','COMMIT_NOT_CONFIRMED');
});
test('asynchronous writer is not considered committed',()=>{
 checked(challenged(),()=>proof(),()=>Promise.resolve('CONSUMED_EVIDENCE_ONLY'),
  'COMMIT_NOT_CONFIRMED');
});
test('issuer failure fails closed without write',()=>{
 let called=0;
 checked(challenged(),()=>{throw Error('issuer offline');},
  ()=>{called++;return 'CONSUMED_EVIDENCE_ONLY';},
  'ISSUANCE_OR_CONSUMPTION_FAILURE');
 assert.equal(called,0);
});
test('writer failure fails closed',()=>{
 checked(challenged(),()=>proof(),()=>{throw Error('DB offline');},
  'ISSUANCE_OR_CONSUMPTION_FAILURE');
});
test('same nonce is accepted by test-state consumer at most once',()=>{
 const seen=new Set(),consume=req=>{
  if(seen.has(req.nonceSha256))return 'DENY_NONCE_REPLAY';
  seen.add(req.nonceSha256);return 'CONSUMED_EVIDENCE_ONLY';
 };
 const x=challenged();assert.equal(inspect(x,()=>proof(),consume).evidenceConsumed,true);
 checked(x,()=>proof(),consume,'NONCE_REPLAY');
});
