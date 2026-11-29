import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';
import {inspectWitnessedRosterCheckpoint as inspect} from './registry-pin-witnessed-roster-checkpoint.mjs';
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
function denied(x,reason){
 const out=inspect(x);assert.equal(out.checkpointVerified,false,JSON.stringify(out));
 assert.equal(out.reason,reason);assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);assert.equal(out.stateChanged,false);
}
test('matching witness checkpoint and roster attest yet authorization stays DENY',()=>{
 const out=inspect(witnessed());assert.equal(out.checkpointVerified,true,JSON.stringify(out));
 assert.equal(out.checkpointSequence,44);assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');assert.equal(out.releaseAllowed,false);
});
test('lower sequence than caller protected floor is rejected',()=>{
 const x=witnessed();x.minimumCheckpointSequence=45;denied(x,'CHECKPOINT_ROLLBACK');
});
test('forked roster digest is rejected',()=>{
 const x=witnessed();x.checkpointEnvelope.checkpoint.rosterSha256='f'.repeat(64);
 denied(x,'CHECKPOINT_ROSTER_FORK');
});
test('mismatched roster generation is rejected',()=>{
 const x=witnessed();x.checkpointEnvelope.checkpoint.generation=13;
 denied(x,'CHECKPOINT_ROSTER_FORK');
});
test('mismatched registry key is rejected',()=>{
 const x=witnessed();x.checkpointEnvelope.checkpoint.registryKey='foreign-registry';
 denied(x,'CHECKPOINT_ROSTER_FORK');
});
test('witness identity substitution is rejected',()=>{
 const x=witnessed();x.expectedWitnessId='witness-west';denied(x,'WITNESS_PIN_MISMATCH');
});
test('witness key substitution is rejected',()=>{
 const x=witnessed();x.checkpointEnvelope.witnessPublicJwk=jwk(attacker);
 denied(x,'WITNESS_KEY_SUBSTITUTION');
});
test('witness signature forgery is rejected',()=>{
 const x=witnessed();
 x.checkpointEnvelope.signatureBase64Url=sign('sha256',Buffer.from('forgery'),attacker.privateKey).toString('base64url');
 denied(x,'INVALID_WITNESS_SIGNATURE');
});
test('witness signing key reused as governor is rejected',()=>{
 const x=witnessed();x.expectedWitnessFingerprint=fp(governor);
 x.checkpointEnvelope.witnessFingerprint=fp(governor);
 denied(x,'NON_DISTINCT_WITNESS_KEY');
});
test('invalid signed commit cannot be masked by checkpoint',()=>{
 const x=witnessed();
 x.rosterBoundCommit.reconciliation.storageAttestation.snapshot.evidenceSha256='f'.repeat(64);
 denied(x,'ROSTER_BOUND_SIGNED_COMMIT_SIGNED_STORAGE_RECEIPT_CONFLICT');
});
test('roster rollback fails independently of witness signature',()=>{
 const x=witnessed();x.rosterBoundCommit.roster.expectedGeneration=13;
 denied(x,'ROSTER_BOUND_KEY_ROSTER_ROSTER_ROLLBACK_OR_FORK');
});
test('missing checkpoint fails closed',()=>{
 const x=witnessed();x.checkpointEnvelope={};denied(x,'INVALID_CHECKPOINT');
});
test('getter and symbol injected into checkpoint are rejected without execution',()=>{
 const x=witnessed();let hits=0;
 Object.defineProperty(x.checkpointEnvelope.checkpoint,'generation',{get(){hits++;throw Error('getter');}});
 denied(x,'INVALID_CHECKPOINT');assert.equal(hits,0);
 denied({...witnessed(),[Symbol('unexpected')]:1},'INVALID_INPUT');
});
