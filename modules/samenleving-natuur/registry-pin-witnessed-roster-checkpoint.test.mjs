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


test('invalid witness DER refuses hostile JWK without enumeration',()=>{
 const x=witnessed();let calls=0;
 x.checkpointEnvelope.witnessPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){calls++;throw Error('hostile witness key enumeration');}
 });
 const der=Buffer.from(x.checkpointEnvelope.signatureBase64Url,'base64url');
 assert.equal(der[2],0x02);
 der[2]=0x03;
 x.checkpointEnvelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_WITNESS_SIGNATURE_ENCODING');
 assert.equal(calls,0);
});

test('witness DER zero scalar is rejected before JWK inspection',()=>{
 const x=witnessed();
 x.checkpointEnvelope.signatureBase64Url=
  Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 denied(x,'INVALID_WITNESS_SIGNATURE_ENCODING');
});

test('witness DER nonminimal integer is refused',()=>{
 const x=witnessed();
 x.checkpointEnvelope.signatureBase64Url=
  Buffer.from([0x30,0x07,0x02,0x02,0x00,0x01,0x02,0x01,0x01]).toString('base64url');
 denied(x,'INVALID_WITNESS_SIGNATURE_ENCODING');
});

test('witness JWK accessors are rejected without execution after DER preflight',()=>{
 const x=witnessed();let calls=0;
 Object.defineProperty(x.checkpointEnvelope.witnessPublicJwk,'x',{get(){
  calls++;throw Error('witness JWK getter must not run');
 }});
 denied(x,'INVALID_CHECKPOINT');
 assert.equal(calls,0);
});

test('noncanonical witness JWK coordinate aliases are rejected',()=>{
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 for(const name of ['x','y']){
  const x=witnessed();
  const key=x.checkpointEnvelope.witnessPublicJwk;
  const last=alphabet.indexOf(key[name].at(-1));
  assert.ok(last>=0&&last%4===0);
  const alias=key[name].slice(0,-1)+alphabet[last+1];
  assert.deepEqual(Buffer.from(alias,'base64url'),Buffer.from(key[name],'base64url'));
  key[name]=alias;
  denied(x,'INVALID_CHECKPOINT');
 }
});

test('witness decisions and unresolved gate list are immutable DENY-only',()=>{
 const valid=inspect(witnessed());
 assert.equal(valid.checkpointVerified,true,JSON.stringify(valid));
 assert.equal(Object.isFrozen(valid),true);
 assert.equal(Object.isFrozen(valid.unresolvedGates),true);
 assert.throws(()=>{valid.authorization='ALLOW';},TypeError);
 assert.throws(()=>{valid.unresolvedGates.push('AUTHORIZED');},TypeError);
 const invalid=witnessed();
 invalid.minimumCheckpointSequence=45;
 const deniedResult=inspect(invalid);
 assert.equal(deniedResult.checkpointVerified,false);
 assert.equal(Object.isFrozen(deniedResult),true);
 assert.throws(()=>{deniedResult.authorization='ALLOW';},TypeError);
 assert.equal(deniedResult.releaseAllowed,false);
});


test('witness P-256 zero point is rejected before JWK import',()=>{
 const x=witnessed();
 x.checkpointEnvelope.witnessPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.checkpointEnvelope.witnessPublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'INVALID_CHECKPOINT');
});

test('witness P-256 x coordinate equal to field prime is rejected',()=>{
 const x=witnessed();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 assert.equal(prime.length,32);
 x.checkpointEnvelope.witnessPublicJwk.x=prime.toString('base64url');
 denied(x,'INVALID_CHECKPOINT');
});

test('witness P-256 y coordinate equal to field prime is rejected',()=>{
 const x=witnessed();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.checkpointEnvelope.witnessPublicJwk.y=prime.toString('base64url');
 denied(x,'INVALID_CHECKPOINT');
});

test('witness P-256 off-curve near-zero point is rejected',()=>{
 const x=witnessed();
 const y=Buffer.alloc(32);y[31]=1;
 x.checkpointEnvelope.witnessPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.checkpointEnvelope.witnessPublicJwk.y=y.toString('base64url');
 denied(x,'INVALID_CHECKPOINT');
});

test('valid witnessed roster P-256 point remains immutable DENY-only',()=>{
 const out=inspect(witnessed());
 assert.equal(out.checkpointVerified,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


test('witness never invokes nested roster registry pin getter',()=>{
 const x=witnessed();let calls=0;
 Object.defineProperty(x.rosterBoundCommit.roster,'expectedRegistryKey',{get(){
  calls++;throw Error('hostile registry pin getter');
 }});
 denied(x,'INVALID_ROSTER_BOUND_INPUT');
 assert.equal(calls,0);
});

test('witness never invokes nested reconciliation storage pin getter',()=>{
 const x=witnessed();let calls=0;
 Object.defineProperty(x.rosterBoundCommit.reconciliation,'expectedStoreFingerprint',{get(){
  calls++;throw Error('hostile storage key pin getter');
 }});
 denied(x,'INVALID_ROSTER_BOUND_INPUT');
 assert.equal(calls,0);
});

test('witness rejects inherited roster registry key without reading it',()=>{
 const x=witnessed();const roster=x.rosterBoundCommit.roster;
 const expectedRegistryKey=roster.expectedRegistryKey;
 delete roster.expectedRegistryKey;
 Object.setPrototypeOf(roster,{expectedRegistryKey});
 denied(x,'INVALID_ROSTER_BOUND_INPUT');
});

test('witness snapshots roster pin exactly once across verification',()=>{
 const x=witnessed(),original=x.rosterBoundCommit.roster;
 const reads=new Map();
 x.rosterBoundCommit.roster=new Proxy(original,{
  getOwnPropertyDescriptor(target,property){
   reads.set(property,(reads.get(property)||0)+1);
   return Reflect.getOwnPropertyDescriptor(target,property);
  }
 });
 const out=inspect(x);
 assert.equal(out.checkpointVerified,true,JSON.stringify(out));
 for(const field of Object.keys(original))
  assert.equal(reads.get(field),1,'roster pin reread: '+field);
 assert.equal(out.authorization,'DENY');
});

test('changing roster pin Proxy cannot alter verified checkpoint',()=>{
 const x=witnessed(),original=x.rosterBoundCommit.roster;
 let reads=0;
 x.rosterBoundCommit.roster=new Proxy(original,{
  getOwnPropertyDescriptor(target,property){
   const descriptor=Reflect.getOwnPropertyDescriptor(target,property);
   if(property==='expectedRegistryKey'){
    reads++;
    return {...descriptor,value:reads===1?'other-registry':descriptor.value};
   }
   return descriptor;
  }
 });
 const out=inspect(x);
 assert.equal(out.checkpointVerified,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(reads,1);
});


test('witness reads nested receipt signer fingerprint exactly once',()=>{
 const x=witnessed();
 const receipt=x.rosterBoundCommit.reconciliation.signedReceipt;
 const reads=new Map();
 x.rosterBoundCommit.reconciliation.signedReceipt=new Proxy(receipt,{
  getOwnPropertyDescriptor(target,property){
   reads.set(property,(reads.get(property)||0)+1);
   return Reflect.getOwnPropertyDescriptor(target,property);
  }
 });
 const out=inspect(x);
 assert.equal(out.checkpointVerified,true,JSON.stringify(out));
 for(const field of Object.keys(receipt))
  assert.equal(reads.get(field),1,'receipt identity field reread: '+field);
 assert.equal(out.authorization,'DENY');
});

test('witness rejects changing nested signer fingerprint on first read',()=>{
 const x=witnessed();
 const receipt=x.rosterBoundCommit.reconciliation.signedReceipt;
 let reads=0;
 x.rosterBoundCommit.reconciliation.signedReceipt=new Proxy(receipt,{
  getOwnPropertyDescriptor(target,property){
   const descriptor=Reflect.getOwnPropertyDescriptor(target,property);
   if(property==='expectedSignerFingerprint'){
    reads++;
    return {...descriptor,value:reads===1?'f'.repeat(64):descriptor.value};
   }
   return descriptor;
  }
 });
 const out=inspect(x);
 assert.equal(out.checkpointVerified,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(reads,1);
});

test('witness rejects receipt signer pin getter without invoking it',()=>{
 const x=witnessed();let calls=0;
 Object.defineProperty(x.rosterBoundCommit.reconciliation.signedReceipt,
  'expectedSignerFingerprint',{get(){
   calls++;throw Error('hostile receipt signer pin getter');
  }});
 denied(x,'INVALID_ROSTER_BOUND_INPUT');
 assert.equal(calls,0);
});

test('witness rejects inherited nested signer pin',()=>{
 const x=witnessed();
 const receipt=x.rosterBoundCommit.reconciliation.signedReceipt;
 const expectedSignerFingerprint=receipt.expectedSignerFingerprint;
 delete receipt.expectedSignerFingerprint;
 Object.setPrototypeOf(receipt,{expectedSignerFingerprint});
 denied(x,'INVALID_ROSTER_BOUND_INPUT');
});

test('snapshot of authentic receipt signer stays verified without authorization',()=>{
 const out=inspect(witnessed());
 assert.equal(out.checkpointVerified,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});
