import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';
import {inspectSignedCheckpointFloorReader as inspect,SIGNED_FLOOR_READER_SCHEMA as SCHEMA} from './registry-pin-signed-checkpoint-floor-reader.mjs';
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
function denied(input,reason){
 const out=inspect(input);assert.equal(out.readerEvidenceValid,false,JSON.stringify(out));
 assert.equal(out.reason,reason);assert.equal(out.authorization,'DENY');
 assert.equal(out.stateChanged,false);assert.equal(out.executionAllowed,false);
}
test('matching signed reader claim and witness floor remain DENY',()=>{
 const out=inspect(signed());assert.equal(out.readerEvidenceValid,true,JSON.stringify(out));
 assert.equal(out.floorRevision,7);assert.equal(out.checkpointSequence,44);
 assert.equal(out.trust,'NOT_ESTABLISHED');assert.equal(out.releaseAllowed,false);
});
test('wrong reader identity rejected',()=>{
 const x=signed();x.expectedReaderId='other-reader';denied(x,'READER_IDENTITY_PIN_MISMATCH');
});
test('wrong database role rejected',()=>{
 const x=signed();x.expectedDatabaseRole='some_other_role';
 denied(x,'READER_IDENTITY_PIN_MISMATCH');
});
test('substituted caller key pin rejected',()=>{
 const x=signed();x.expectedReaderFingerprint=fp(attacker);
 denied(x,'READER_IDENTITY_PIN_MISMATCH');
});
test('substituted public signing key rejected',()=>{
 const x=signed();x.readerAttestation.readerPublicJwk=jwk(attacker);
 denied(x,'READER_KEY_SUBSTITUTION');
});
test('forged reader signature rejected',()=>{
 const x=signed();x.readerAttestation.signatureBase64Url=
 sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 denied(x,'INVALID_READER_SIGNATURE');
});
test('tampered signed floor row differs from provided readback',()=>{
 const x=signed();x.readerAttestation.claim.floorReadback.rosterSha256='f'.repeat(64);
 denied(x,'SIGNED_READBACK_MISMATCH');
});
test('matching mutated signed claim without re-signing fails',()=>{
 const x=signed();x.readerAttestation.claim.readerId='another-reader';
 x.expectedReaderId='another-reader';denied(x,'INVALID_READER_SIGNATURE');
});
test('invalid authentication mode is refused',()=>{
 const x=signed();x.readerAttestation.claim.authMode='set-role';
 denied(x,'INVALID_READER_ATTESTATION');
});
test('reused witness signing key is refused',()=>{
 const x=signed();
 x.expectedReaderFingerprint=x.checkpointBinding.witnessedCheckpoint.expectedWitnessFingerprint;
 x.readerAttestation.readerFingerprint=x.expectedReaderFingerprint;
 denied(x,'REUSED_READER_SIGNING_KEY');
});
test('underlying stale witness cannot be masked by signed reader claim',()=>{
 const x=signed();x.checkpointBinding.floorReadback.checkpointSequence=45;
 x.readerAttestation.claim.floorReadback.checkpointSequence=45;
 denied(x,'INVALID_READER_SIGNATURE');
});
test('underlying floor mismatch fails even if signed claim matches old data',()=>{
 const x=signed();x.checkpointBinding.expectedFloorRevision=8;
 denied(x,'FLOOR_FLOOR_REVISION_MISMATCH');
});
test('missing signature or extra keys fail closed',()=>{
 const x=signed();x.readerAttestation.signatureBase64Url='';
 denied(x,'INVALID_READER_ATTESTATION');
 denied({...signed(),unexpected:1},'INVALID_READER_ATTESTATION');
});
test('accessor is not invoked on untrusted signed row',()=>{
 const x=signed();let reads=0;
 Object.defineProperty(x.readerAttestation.claim.floorReadback,'revision',{
  get(){reads++;throw Error('getter');}});
 denied(x,'INVALID_READER_ATTESTATION');assert.equal(reads,0);
});


test('signed checkpoint floor reader fixture satisfies every attestation input invariant',()=>{
 const x=signed(),att=x.readerAttestation,claim=att.claim,row=claim.floorReadback;
 const valid=(o,fields)=>o&&typeof o==='object'&&!Array.isArray(o)&&
  Object.getPrototypeOf(o)===Object.prototype&&
  Reflect.ownKeys(o).length===fields.length&&
  fields.every(k=>Object.hasOwn(o,k)&&Object.hasOwn(Object.getOwnPropertyDescriptor(o,k),'value'));
 const hex=y=>typeof y==='string'&&/^[0-9a-f]{64}$/.test(y);
 const goodRole=y=>typeof y==='string'&&/^[a-z_][a-z0-9_]{2,79}$/.test(y);
 const goodId=y=>typeof y==='string'&&/^[a-z0-9-]{3,80}$/.test(y);
 const checks={
  input:valid(x,['checkpointBinding','readerAttestation','expectedReaderId','expectedReaderFingerprint','expectedDatabaseRole']),
  binding:valid(x.checkpointBinding,['witnessedCheckpoint','floorReadback','expectedFloorRevision']),
  attestation:valid(att,['claim','readerPublicJwk','readerFingerprint','signatureBase64Url']),
  claim:valid(claim,['schema','floorReadback','readerId','databaseRole','authMode']),
  row:valid(row,['registryKey','checkpointSequence','rosterGeneration','rosterSha256','revision']),
  readback:valid(x.checkpointBinding.floorReadback,['registryKey','checkpointSequence','rosterGeneration','rosterSha256','revision']),
  jwk:valid(att.readerPublicJwk,['kty','crv','x','y']),
  expectedReaderId:goodId(x.expectedReaderId),
  expectedDatabaseRole:goodRole(x.expectedDatabaseRole),
  expectedReaderFingerprint:hex(x.expectedReaderFingerprint),
  readerFingerprint:hex(att.readerFingerprint),
  schema:claim.schema===SCHEMA,
  readerId:goodId(claim.readerId),
  databaseRole:goodRole(claim.databaseRole),
  authMode:claim.authMode==='postgres-password-login',
  registryKey:goodId(row.registryKey),
  checkpointSequence:Number.isSafeInteger(row.checkpointSequence)&&row.checkpointSequence>0,
  rosterGeneration:Number.isSafeInteger(row.rosterGeneration)&&row.rosterGeneration>0,
  revision:Number.isSafeInteger(row.revision)&&row.revision>0,
  rosterSha256:hex(row.rosterSha256),
  jwkType:att.readerPublicJwk.kty==='EC'&&att.readerPublicJwk.crv==='P-256',
  jwkX:typeof att.readerPublicJwk.x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(att.readerPublicJwk.x),
  jwkY:typeof att.readerPublicJwk.y==='string'&&/^[A-Za-z0-9_-]{43}$/.test(att.readerPublicJwk.y),
  signature:typeof att.signatureBase64Url==='string'&&/^[A-Za-z0-9_-]{11,107}$/.test(att.signatureBase64Url)
 };
 assert.deepEqual(Object.entries(checks).filter(([,ok])=>!ok).map(([name])=>name),[]);
});


test('malformed floor reader DER tag is rejected before substituted key import',()=>{
 const x=signed();
 x.readerAttestation.readerPublicJwk=jwk(attacker);
 const bytes=Buffer.from(x.readerAttestation.signatureBase64Url,'base64url');
 assert.equal(bytes[2],0x02);
 bytes[2]=0x03;
 x.readerAttestation.signatureBase64Url=bytes.toString('base64url');
 denied(x,'INVALID_READER_SIGNATURE_ENCODING');
});

test('floor reader zero ECDSA r scalar is rejected',()=>{
 const x=signed();
 x.readerAttestation.signatureBase64Url=
  Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 denied(x,'INVALID_READER_SIGNATURE_ENCODING');
});

test('floor reader redundant DER integer leading zero is rejected',()=>{
 const x=signed();
 x.readerAttestation.signatureBase64Url=
  Buffer.from([0x30,0x07,0x02,0x02,0x00,0x01,0x02,0x01,0x01]).toString('base64url');
 denied(x,'INVALID_READER_SIGNATURE_ENCODING');
});

test('floor reader ECDSA r at P-256 group order is rejected',()=>{
 const x=signed();
 const n=Buffer.from('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551','hex');
 const der=Buffer.concat([Buffer.from([0x30,0x26,0x02,0x21,0x00]),n,
  Buffer.from([0x02,0x01,0x01])]);
 assert.equal(der[1],der.length-2);
 x.readerAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_READER_SIGNATURE_ENCODING');
});

test('oversized signed floor reader signature fails input envelope',()=>{
 const x=signed();
 x.readerAttestation.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_READER_ATTESTATION');
});

test('authentic floor reader signature remains DENY-only after DER preflight',()=>{
 const out=inspect(signed());
 assert.equal(out.readerEvidenceValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


function aliasedReaderCoordinate(coordinate){
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 const index=alphabet.indexOf(coordinate.at(-1));
 assert.equal(coordinate.length,43);
 assert.ok(index>=0&&index%4===0);
 const alias=coordinate.slice(0,-1)+alphabet[index+1];
 assert.deepEqual(Buffer.from(alias,'base64url'),Buffer.from(coordinate,'base64url'));
 return alias;
}

test('invalid reader DER is rejected without enumerating hostile JWK',()=>{
 const x=signed();let enumerations=0;
 x.readerAttestation.readerPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){enumerations++;throw Error('hostile JWK enumeration');}
 });
 const der=Buffer.from(x.readerAttestation.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.readerAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_READER_SIGNATURE_ENCODING');
 assert.equal(enumerations,0);
});

test('oversized reader signature is rejected without inspecting hostile JWK',()=>{
 const x=signed();let enumerations=0;
 x.readerAttestation.readerPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){enumerations++;throw Error('hostile JWK must remain unread');}
 });
 x.readerAttestation.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_READER_ATTESTATION');
 assert.equal(enumerations,0);
});

test('reader JWK accessor is never invoked after valid DER preflight',()=>{
 const x=signed();let getterCalls=0;
 Object.defineProperty(x.readerAttestation.readerPublicJwk,'x',{get(){
  getterCalls++;throw Error('untrusted JWK accessor');}
 });
 denied(x,'INVALID_READER_ATTESTATION');
 assert.equal(getterCalls,0);
});

test('floor reader x coordinate trailing-bit alias is rejected',()=>{
 const x=signed();
 x.readerAttestation.readerPublicJwk.x=aliasedReaderCoordinate(
  x.readerAttestation.readerPublicJwk.x);
 denied(x,'INVALID_READER_ATTESTATION');
});

test('floor reader y coordinate trailing-bit alias is rejected',()=>{
 const x=signed();
 x.readerAttestation.readerPublicJwk.y=aliasedReaderCoordinate(
  x.readerAttestation.readerPublicJwk.y);
 denied(x,'INVALID_READER_ATTESTATION');
});

test('canonical floor reader coordinates remain verifiable but DENY-only',()=>{
 const x=signed();
 const key=x.readerAttestation.readerPublicJwk;
 assert.equal(Buffer.from(key.x,'base64url').toString('base64url'),key.x);
 assert.equal(Buffer.from(key.y,'base64url').toString('base64url'),key.y);
 const out=inspect(x);
 assert.equal(out.readerEvidenceValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
});


test('floor reader off-curve zero point is rejected before JWK import',()=>{
 const x=signed();
 x.readerAttestation.readerPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.readerAttestation.readerPublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'INVALID_READER_ATTESTATION');
});

test('floor reader P-256 x coordinate equal to field prime is rejected',()=>{
 const x=signed();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 assert.equal(prime.length,32);
 x.readerAttestation.readerPublicJwk.x=prime.toString('base64url');
 denied(x,'INVALID_READER_ATTESTATION');
});

test('floor reader P-256 y coordinate equal to field prime is rejected',()=>{
 const x=signed();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.readerAttestation.readerPublicJwk.y=prime.toString('base64url');
 denied(x,'INVALID_READER_ATTESTATION');
});

test('floor reader off-curve near-zero point is rejected',()=>{
 const x=signed();
 const y=Buffer.alloc(32);y[31]=1;
 x.readerAttestation.readerPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.readerAttestation.readerPublicJwk.y=y.toString('base64url');
 denied(x,'INVALID_READER_ATTESTATION');
});

test('authentic signed floor reader point remains valid with DENY authorization',()=>{
 const out=inspect(signed());
 assert.equal(out.readerEvidenceValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});
