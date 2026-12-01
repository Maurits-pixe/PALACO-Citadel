import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';
import {SIGNED_FLOOR_READER_SCHEMA as SCHEMA} from './registry-pin-signed-checkpoint-floor-reader.mjs';
import {inspectChallengeBoundFloorReader as inspect,FLOOR_READER_CHALLENGE_SCHEMA as CHALLENGE} from './registry-pin-floor-reader-challenge.mjs';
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
function denied(x,reason){
 const v=inspect(x);assert.equal(v.challengeMatched,false,JSON.stringify(v));
 assert.equal(v.reason,reason);assert.equal(v.authorization,'DENY');
 assert.equal(v.stateChanged,false);assert.equal(v.executionAllowed,false);
}
test('signed challenge binds nonce, floor and reader but never authorizes',()=>{
 const v=inspect(challenged());assert.equal(v.challengeMatched,true,JSON.stringify(v));
 assert.equal(v.floorRevision,7);assert.equal(v.authorization,'DENY');
 assert.equal(v.trust,'NOT_ESTABLISHED');assert.equal(v.releaseAllowed,false);
});
test('replayed evidence fails for distinct expected nonce',()=>{
 const x=challenged();x.expectedRequestNonceSha256='e'.repeat(64);
 denied(x,'CHALLENGE_NONCE_MISMATCH');
});
test('claim nonce modification invalidates signature',()=>{
 const x=challenged();x.challengeAttestation.claim.requestNonceSha256='e'.repeat(64);
 x.expectedRequestNonceSha256='e'.repeat(64);
 denied(x,'INVALID_CHALLENGE_SIGNATURE');
});
test('wrong request signer pin denied',()=>{
 const x=challenged();x.expectedChallengeSignerFingerprint=fp(attacker);
 denied(x,'CHALLENGE_SIGNER_PIN_MISMATCH');
});
test('key substitution denied',()=>{
 const x=challenged();x.challengeAttestation.signerPublicJwk=jwk(attacker);
 denied(x,'CHALLENGE_KEY_SUBSTITUTION');
});
test('attacker signature cannot replace valid challenge',()=>{
 const x=challenged();x.challengeAttestation.signatureBase64Url=
 sign('sha256',Buffer.from('unrelated'),attacker.privateKey).toString('base64url');
 denied(x,'INVALID_CHALLENGE_SIGNATURE');
});
test('mismatched registry denied',()=>{
 const x=challenged();x.challengeAttestation.claim.registryKey='foreign-registry';
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('mismatched revision denied',()=>{
 const x=challenged();x.challengeAttestation.claim.floorRevision=8;
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('mismatched hash denied',()=>{
 const x=challenged();x.challengeAttestation.claim.floorRosterSha256='a'.repeat(64);
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('mismatched reader denied',()=>{
 const x=challenged();x.challengeAttestation.claim.readerId='foreign-reader';
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('mismatched database role denied',()=>{
 const x=challenged();x.challengeAttestation.claim.databaseRole='other_reader';
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('mismatched reader signer denied',()=>{
 const x=challenged();x.challengeAttestation.claim.signedFloorReaderFingerprint=fp(attacker);
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('invalid signed floor cannot be disguised by valid challenge',()=>{
 const x=challenged();x.signedFloorReader.expectedDatabaseRole='other_reader';
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});
test('extra keys fail closed',()=>{
 denied({...challenged(),unexpected:1},'INVALID_CHALLENGE');
});
test('getter injection not invoked',()=>{
 const x=challenged();let readCount=0;
 Object.defineProperty(x.challengeAttestation.claim,'floorRevision',{get(){readCount++;throw Error('trap');}});
 denied(x,'INVALID_CHALLENGE');assert.equal(readCount,0);
});


test('challenge DER tag mismatch is rejected before substituted key import',()=>{
 const x=challenged();
 x.challengeAttestation.signerPublicJwk=jwk(attacker);
 const bytes=Buffer.from(x.challengeAttestation.signatureBase64Url,'base64url');
 assert.equal(bytes[2],0x02);
 bytes[2]=0x03;
 x.challengeAttestation.signatureBase64Url=bytes.toString('base64url');
 denied(x,'INVALID_CHALLENGE_SIGNATURE_ENCODING');
});

test('challenge DER zero ECDSA scalar is refused',()=>{
 const x=challenged();
 x.challengeAttestation.signatureBase64Url=
  Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 denied(x,'INVALID_CHALLENGE_SIGNATURE_ENCODING');
});

test('challenge DER redundant leading zero is refused',()=>{
 const x=challenged();
 x.challengeAttestation.signatureBase64Url=
  Buffer.from([0x30,0x07,0x02,0x02,0x00,0x01,0x02,0x01,0x01]).toString('base64url');
 denied(x,'INVALID_CHALLENGE_SIGNATURE_ENCODING');
});

test('challenge ECDSA scalar at group order is refused',()=>{
 const x=challenged();
 const n=Buffer.from('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551','hex');
 const der=Buffer.concat([Buffer.from([0x30,0x26,0x02,0x21,0x00]),n,
  Buffer.from([0x02,0x01,0x01])]);
 assert.equal(der[1],der.length-2);
 x.challengeAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_CHALLENGE_SIGNATURE_ENCODING');
});

test('oversized challenge DER transport is refused at envelope boundary',()=>{
 const x=challenged();
 x.challengeAttestation.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_CHALLENGE');
});

test('valid challenge remains verifiable with no execution or release authority',()=>{
 const out=inspect(challenged());
 assert.equal(out.challengeMatched,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


test('challenge binding does not invoke reader checkpointBinding getter',()=>{
 const x=challenged();let calls=0;
 Object.defineProperty(x.signedFloorReader,'checkpointBinding',{get(){
  calls++;throw Error('untrusted reader binding getter');
 }});
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
 assert.equal(calls,0);
});

test('challenge binding does not invoke nested floorReadback getter',()=>{
 const x=challenged();let calls=0;
 Object.defineProperty(x.signedFloorReader.checkpointBinding,'floorReadback',{get(){
  calls++;throw Error('untrusted floor readback getter');
 }});
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
 assert.equal(calls,0);
});

test('challenge binding does not invoke nested floor registry getter',()=>{
 const x=challenged();let calls=0;
 Object.defineProperty(x.signedFloorReader.checkpointBinding.floorReadback,'registryKey',{get(){
  calls++;throw Error('untrusted registry key getter');
 }});
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
 assert.equal(calls,0);
});

test('challenge binding does not invoke expected reader identity getter',()=>{
 const x=challenged();let calls=0;
 Object.defineProperty(x.signedFloorReader,'expectedReaderId',{get(){
  calls++;throw Error('untrusted reader identity getter');
 }});
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
 assert.equal(calls,0);
});

test('challenge binding rejects inherited floor registry property',()=>{
 const x=challenged();
 const floor=x.signedFloorReader.checkpointBinding.floorReadback;
 const registryKey=floor.registryKey;
 delete floor.registryKey;
 Object.setPrototypeOf(floor,{registryKey});
 denied(x,'CHALLENGE_READER_EVIDENCE_CONFLICT');
});

test('valid challenge retains DENY-only result after descriptor-only reader binding',()=>{
 const out=inspect(challenged());
 assert.equal(out.challengeMatched,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
});


test('invalid challenge DER does not enumerate hostile signer JWK proxy',()=>{
 const x=challenged();let enumerations=0;
 x.challengeAttestation.signerPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){enumerations++;throw Error('signer JWK enumeration denied');}
 });
 const der=Buffer.from(x.challengeAttestation.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.challengeAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_CHALLENGE_SIGNATURE_ENCODING');
 assert.equal(enumerations,0);
});

test('oversized challenge signature is denied without inspecting signer JWK',()=>{
 const x=challenged();let enumerations=0;
 x.challengeAttestation.signerPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){enumerations++;throw Error('oversize signature must fail before JWK');}
 });
 x.challengeAttestation.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_CHALLENGE');
 assert.equal(enumerations,0);
});

test('canonical DER still rejects malformed challenge signer JWK without accessors',()=>{
 const x=challenged();let getterCalls=0;
 Object.defineProperty(x.challengeAttestation.signerPublicJwk,'x',{get(){
  getterCalls++;throw Error('JWK accessor should not execute');
 }});
 denied(x,'INVALID_CHALLENGE');
 assert.equal(getterCalls,0);
});

test('canonical challenge with substituted signer remains pinned after deferred JWK check',()=>{
 const x=challenged();
 x.challengeAttestation.signerPublicJwk=jwk(attacker);
 denied(x,'CHALLENGE_KEY_SUBSTITUTION');
});

test('signed challenge remains DENY-only after deferred signer key inspection',()=>{
 const out=inspect(challenged());
 assert.equal(out.challengeMatched,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.stateChanged,false);
 assert.equal(Object.isFrozen(out),true);
});


function aliasedCoordinate(coordinate){
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 const last=alphabet.indexOf(coordinate.at(-1));
 assert.equal(coordinate.length,43);
 assert.ok(last>=0);
 assert.equal(last%4,0,'canonical 32-byte coordinate must end on a 4-bit boundary');
 const alternate=coordinate.slice(0,-1)+alphabet[last+1];
 assert.deepEqual(Buffer.from(alternate,'base64url'),Buffer.from(coordinate,'base64url'));
 assert.notEqual(alternate,coordinate);
 return alternate;
}

test('challenge signer JWK x trailing-bit alias is rejected before key import',()=>{
 const x=challenged();
 const original=x.challengeAttestation.signerPublicJwk.x;
 x.challengeAttestation.signerPublicJwk.x=aliasedCoordinate(original);
 denied(x,'INVALID_CHALLENGE');
});

test('challenge signer JWK y trailing-bit alias is rejected before key import',()=>{
 const x=challenged();
 const original=x.challengeAttestation.signerPublicJwk.y;
 x.challengeAttestation.signerPublicJwk.y=aliasedCoordinate(original);
 denied(x,'INVALID_CHALLENGE');
});

test('canonical signer JWK coordinates remain valid and DENY-only',()=>{
 const x=challenged();
 const key=x.challengeAttestation.signerPublicJwk;
 assert.equal(Buffer.from(key.x,'base64url').toString('base64url'),key.x);
 assert.equal(Buffer.from(key.y,'base64url').toString('base64url'),key.y);
 const out=inspect(x);
 assert.equal(out.challengeMatched,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
});


test('challenge signer off-curve zero point is rejected before key import',()=>{
 const x=challenged();
 x.challengeAttestation.signerPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.challengeAttestation.signerPublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'INVALID_CHALLENGE');
});

test('challenge signer x coordinate at P-256 field prime is rejected',()=>{
 const x=challenged();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 assert.equal(prime.length,32);
 x.challengeAttestation.signerPublicJwk.x=prime.toString('base64url');
 denied(x,'INVALID_CHALLENGE');
});

test('challenge signer y coordinate at P-256 field prime is rejected',()=>{
 const x=challenged();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.challengeAttestation.signerPublicJwk.y=prime.toString('base64url');
 denied(x,'INVALID_CHALLENGE');
});

test('challenge signer off-curve near-zero point is rejected',()=>{
 const x=challenged();
 x.challengeAttestation.signerPublicJwk.x=Buffer.alloc(32,0).toString('base64url');
 const y=Buffer.alloc(32,0);y[31]=1;
 x.challengeAttestation.signerPublicJwk.y=y.toString('base64url');
 denied(x,'INVALID_CHALLENGE');
});

test('authentic challenge signing point satisfies P-256 curve validation',()=>{
 const x=challenged();
 const out=inspect(x);
 assert.equal(out.challengeMatched,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});
