import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit as inspect} from './registry-pin-roster-bound-nonce-commit.mjs';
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
function denied(x,reason){
 const result=inspect(x);assert.equal(result.verified,false,JSON.stringify(result));
 assert.equal(result.reason,reason);assert.equal(result.authorization,'DENY');
 assert.equal(result.stateChanged,false);assert.equal(result.executionAllowed,false);
}
test('active signer pinned by roster verifies commit evidence without authorizing it',()=>{
 const result=inspect(setup());assert.equal(result.verified,true,JSON.stringify(result));
 assert.equal(result.rosterGeneration,12);assert.equal(result.authorization,'DENY');
 assert.equal(result.trust,'NOT_ESTABLISHED');assert.equal(result.releaseAllowed,false);
});
test('replay of old roster generation fails closed',()=>{
 const x=setup();x.roster.expectedGeneration=13;
 denied(x,'KEY_ROSTER_ROSTER_ROLLBACK_OR_FORK');
});
test('forked previous roster hash fails closed',()=>{
 const x=setup();x.roster.expectedPreviousRosterSha256='3'.repeat(64);
 denied(x,'KEY_ROSTER_ROSTER_ROLLBACK_OR_FORK');
});
test('previously revoked fingerprint must remain revoked',()=>{
 const x=setup();x.roster.priorRevokedSignerFingerprints.push('4'.repeat(64));
 // A rollback test must present a canonical predecessor history; unsorted
 // predecessor claims are rejected earlier by the roster input gate.
 x.roster.priorRevokedSignerFingerprints.sort();
 denied(x,'KEY_ROSTER_REVOCATION_ROLLBACK');
});
test('storage signer with a different identity is inactive',()=>{
 const x=setup();x.reconciliation.expectedStoreId='different-store';
 denied(x,'INACTIVE_STORAGE_SIGNER');
});
test('storage signing key not present in active roster is inactive',()=>{
 const x=setup();x.reconciliation.expectedStoreFingerprint=fp(attacker);
 denied(x,'INACTIVE_STORAGE_SIGNER');
});
test('signed receipt and roster must target same registry',()=>{
 const x=setup();x.roster.expectedRegistryKey='other-registry';
 denied(x,'KEY_ROSTER_ROSTER_ROLLBACK_OR_FORK');
});
test('signed storage receipt with mismatching evidence is denied',()=>{
 const x=setup();x.reconciliation.storageAttestation.snapshot.evidenceSha256='d'.repeat(64);
 denied(x,'SIGNED_COMMIT_SIGNED_STORAGE_RECEIPT_CONFLICT');
});
test('forged storage signature is denied even with valid roster',()=>{
 const x=setup();x.reconciliation.storageAttestation.signatureBase64Url=
 sign('sha256',Buffer.from('fake'),attacker.privateKey).toString('base64url');
 denied(x,'SIGNED_COMMIT_INVALID_STORAGE_SIGNATURE');
});
test('forged governor signature cannot grant active signer status',()=>{
 const x=setup();x.roster.envelope.signatureBase64Url=
 sign('sha256',Buffer.from('fake'),attacker.privateKey).toString('base64url');
 denied(x,'KEY_ROSTER_INVALID_ROSTER_SIGNATURE');
});
test('missing roster fails closed',()=>{
 denied({reconciliation:fixture(),roster:{}},'INVALID_INPUT');
});
test('unexpected symbol and accessor injection cannot be used',()=>{
 denied({...setup(),[Symbol('inject')]:true},'INVALID_INPUT');
 const x=setup();let called=0;
 Object.defineProperty(x.roster.envelope,'claim',{get(){called++;throw Error('accessor');}});
 denied(x,'KEY_ROSTER_INVALID_KEY_ROSTER');assert.equal(called,0);
});


test('verified roster-bound nonce commit remains immutable and DENY-only',()=>{
 const out=inspect(setup());
 assert.equal(out.verified,true,JSON.stringify(out));
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.executionAllowed=true;},TypeError);
 assert.throws(()=>{out.rosterGeneration=999;},TypeError);
 assert.throws(()=>{out.unresolvedGates.pop();},TypeError);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.rosterGeneration,12);
 assert.equal(out.unresolvedGates.length,5);
});

test('invalid roster-bound nonce commit denial cannot be mutated into approval',()=>{
 const x=setup();
 x.reconciliation.expectedStoreId='different-store';
 const out=inspect(x);
 assert.equal(out.reason,'INACTIVE_STORAGE_SIGNER');
 assert.equal(Object.isFrozen(out),true);
 assert.throws(()=>{out.verified=true;},TypeError);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.releaseAllowed=true;},TypeError);
 assert.equal(out.verified,false);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
});

test('roster-bound nonce commit does not need to read unused claim getter',()=>{
 const x=setup();let reads=0;
 Object.defineProperty(x.roster.envelope,'claim',{get(){
  reads++;throw Error('caller claim accessor must not execute');
 }});
 const out=inspect(x);
 assert.equal(reads,0);
 assert.equal(out.verified,false);
 assert.equal(out.reason,'KEY_ROSTER_INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
});


test('storage snapshot getter is never executed at roster registry boundary',()=>{
 const x=setup();let calls=0;
 Object.defineProperty(x.reconciliation.storageAttestation,'snapshot',{get(){
  calls++;throw Error('untrusted snapshot getter');
 }});
 const out=inspect(x);
 assert.equal(calls,0);
 assert.equal(out.verified,false);
 assert.equal(out.reason,'REGISTRY_BOUNDARY_MISMATCH');
 assert.equal(out.authorization,'DENY');
});

test('signed expectedReceipt getter is never executed at roster registry boundary',()=>{
 const x=setup();let calls=0;
 Object.defineProperty(x.reconciliation.signedReceipt,'expectedReceipt',{get(){
  calls++;throw Error('untrusted receipt getter');
 }});
 const out=inspect(x);
 assert.equal(calls,0);
 assert.equal(out.verified,false);
 assert.equal(out.reason,'REGISTRY_BOUNDARY_MISMATCH');
 assert.equal(out.releaseAllowed,false);
});

test('storage registryKey getter cannot be invoked during roster comparison',()=>{
 const x=setup();let calls=0;
 Object.defineProperty(x.reconciliation.storageAttestation.snapshot,'registryKey',{get(){
  calls++;throw Error('untrusted registry getter');
 }});
 const out=inspect(x);
 assert.equal(calls,0);
 assert.equal(out.verified,false);
 assert.equal(out.reason,'REGISTRY_BOUNDARY_MISMATCH');
});

test('expected receipt registryKey getter cannot bypass roster binding',()=>{
 const x=setup();let calls=0;
 Object.defineProperty(x.reconciliation.signedReceipt.expectedReceipt,'registryKey',{get(){
  calls++;throw Error('untrusted receipt registry getter');
 }});
 const out=inspect(x);
 assert.equal(calls,0);
 assert.equal(out.verified,false);
 assert.equal(out.reason,'REGISTRY_BOUNDARY_MISMATCH');
});

test('ordinary signed roster and storage receipts remain read-only inspection',()=>{
 const out=inspect(setup());
 assert.equal(out.verified,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.stateChanged,false);
 assert.equal(Object.isFrozen(out),true);
});
