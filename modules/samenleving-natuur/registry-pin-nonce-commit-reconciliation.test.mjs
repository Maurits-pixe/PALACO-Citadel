import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {inspectNonceCommitReconciliation as inspect,NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
const signKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const storeKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attacker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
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
function denied(x,reason){
 const y=inspect(x);assert.equal(y.reconciled,false,JSON.stringify(y));
 assert.equal(y.reason,reason);assert.equal(y.authorization,'DENY');
 assert.equal(y.stateChanged,false);assert.equal(y.executionAllowed,false);
}
test('two distinct signed claims match, yet authorization is DENY',()=>{
 const x=inspect(fixture());assert.equal(x.reconciled,true,JSON.stringify(x));
 assert.equal(x.observedStoreVersion,15);assert.equal(x.authorization,'DENY');
 assert.equal(x.trust,'NOT_ESTABLISHED');assert.equal(x.releaseAllowed,false);
});
test('signed storage claim marked pending is rejected',()=>{
 const x=fixture();x.storageAttestation.snapshot.commitState='PENDING';
 denied(x,'NO_COMMITTED_STORAGE_RECEIPT');
});
test('different receipt evidence is a conflict',()=>{
 const x=fixture();x.storageAttestation.snapshot.evidenceSha256='f'.repeat(64);
 denied(x,'SIGNED_STORAGE_RECEIPT_CONFLICT');
});
test('different nonce is a conflict',()=>{
 const x=fixture();x.storageAttestation.snapshot.nonceSha256='f'.repeat(64);
 denied(x,'SIGNED_STORAGE_RECEIPT_CONFLICT');
});
test('different receipt digest is a conflict',()=>{
 const x=fixture();x.storageAttestation.snapshot.receiptSha256='f'.repeat(64);
 denied(x,'SIGNED_STORAGE_RECEIPT_CONFLICT');
});
test('stale store version cannot prove commit',()=>{
 const x=fixture();x.minimumStoreVersion=16;denied(x,'STALE_STORE_VERSION');
});
test('wrong transaction pin refused',()=>{
 const x=fixture();x.expectedTransactionSha256='e'.repeat(64);
 denied(x,'TRANSACTION_PIN_MISMATCH');
});
test('storage public key substituted after signing is refused',()=>{
 const x=fixture();x.storageAttestation.storePublicJwk=jwk(attacker);
 denied(x,'STORAGE_KEY_SUBSTITUTION');
});
test('forged store signature is refused',()=>{
 const x=fixture();x.storageAttestation.signatureBase64Url=
 sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 denied(x,'INVALID_STORAGE_SIGNATURE');
});
test('storage and receipt must not share signing key',()=>{
 const x=fixture();x.expectedStoreFingerprint=fp(signKey);
 x.storageAttestation.expectedStoreFingerprint=fp(signKey);
 denied(x,'NON_INDEPENDENT_SIGNER_KEY');
});
test('wrong store identity fails pin',()=>{
 const x=fixture();x.expectedStoreId='storage-two';denied(x,'STORAGE_PIN_MISMATCH');
});
test('signed receipt forgery refused first',()=>{
 const x=fixture();x.signedReceipt.envelope.signatureBase64Url=
 sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
 denied(x,'SIGNED_RECEIPT_INVALID_RECEIPT_SIGNATURE');
});
test('well-formed but altered commit version invalidates signed snapshot',()=>{
 const x=fixture();x.storageAttestation.snapshot.storeVersion=16;
 denied(x,'INVALID_STORAGE_SIGNATURE');
});
test('getter-bearing evidence and symbol injection fail closed',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.storageAttestation.snapshot,'commitState',{get(){calls++;throw Error('trap');}});
 denied(x,'INVALID_EVIDENCE');assert.equal(calls,0);
 denied({...fixture(),[Symbol('extra')]:true},'INVALID_INPUT');
});


test('reconciled storage and receipt evidence yields immutable DENY-only decision',()=>{
 const out=inspect(fixture());
 assert.equal(out.reconciled,true,JSON.stringify(out));
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.executionAllowed=true;},TypeError);
 assert.throws(()=>{out.observedStoreVersion=1000;},TypeError);
 assert.throws(()=>{out.unresolvedGates.pop();},TypeError);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(out.observedStoreVersion,15);
 assert.equal(out.unresolvedGates.length,5);
});

test('rejected storage evidence cannot mutate denial into authorization',()=>{
 const x=fixture();
 x.minimumStoreVersion=16;
 const out=inspect(x);
 assert.equal(out.reason,'STALE_STORE_VERSION');
 assert.equal(Object.isFrozen(out),true);
 assert.throws(()=>{out.reconciled=true;},TypeError);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.releaseAllowed=true;},TypeError);
 assert.throws(()=>{out.reason='AUTHORIZED';},TypeError);
 assert.equal(out.reconciled,false);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
});

test('malformed nonce reconciliation input returns immutable fail-closed decision',()=>{
 const out=inspect({signedReceipt:{}});
 assert.equal(out.reason,'INVALID_INPUT');
 assert.equal(Object.isFrozen(out),true);
 assert.throws(()=>{out.executionAllowed=true;},TypeError);
 assert.equal(out.executionAllowed,false);
 assert.equal(out.stateChanged,false);
});


test('noncanonical storage DER tag is rejected before substituted key import',()=>{
 const x=fixture();
 x.storageAttestation.storePublicJwk=jwk(attacker);
 const der=Buffer.from(x.storageAttestation.signatureBase64Url,'base64url');
 assert.equal(der[2],0x02);
 der[2]=0x03;
 x.storageAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_STORAGE_SIGNATURE_ENCODING');
});

test('storage ECDSA zero scalar fails canonical DER preflight',()=>{
 const x=fixture();
 // DER SEQUENCE of two INTEGERs, with forbidden zero r.
 const der=Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]);
 x.storageAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_STORAGE_SIGNATURE_ENCODING');
});

test('storage ECDSA nonminimal positive INTEGER is rejected',()=>{
 const x=fixture();
 const der=Buffer.from([0x30,0x07,0x02,0x02,0x00,0x01,0x02,0x01,0x01]);
 x.storageAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_STORAGE_SIGNATURE_ENCODING');
});

test('storage signature exceeding canonical P-256 DER limit fails envelope gate',()=>{
 const x=fixture();
 x.storageAttestation.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('canonical storage signature remains valid but authorization stays denied',()=>{
 const out=inspect(fixture());
 assert.equal(out.reconciled,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


function aliasedStorageCoordinate(coordinate){
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 const last=alphabet.indexOf(coordinate.at(-1));
 assert.equal(coordinate.length,43);
 assert.ok(last>=0&&last%4===0);
 const alias=coordinate.slice(0,-1)+alphabet[last+1];
 assert.deepEqual(Buffer.from(alias,'base64url'),Buffer.from(coordinate,'base64url'));
 return alias;
}

test('bad storage DER does not enumerate hostile storage JWK',()=>{
 const x=fixture();let calls=0;
 x.storageAttestation.storePublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){calls++;throw Error('hostile JWK enumeration');}
 });
 const der=Buffer.from(x.storageAttestation.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.storageAttestation.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_STORAGE_SIGNATURE_ENCODING');
 assert.equal(calls,0);
});

test('oversized storage signature does not enumerate hostile JWK',()=>{
 const x=fixture();let calls=0;
 x.storageAttestation.storePublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){calls++;throw Error('hostile JWK enumeration');}
 });
 x.storageAttestation.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_STORAGE_ATTESTATION');
 assert.equal(calls,0);
});

test('canonical storage signature does not invoke malicious JWK coordinate getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.storageAttestation.storePublicJwk,'x',{get(){
  calls++;throw Error('storage JWK getter must not run');
 }});
 denied(x,'INVALID_STORAGE_ATTESTATION');
 assert.equal(calls,0);
});

test('noncanonical storage JWK x trailing bits fail closed',()=>{
 const x=fixture();
 x.storageAttestation.storePublicJwk.x=aliasedStorageCoordinate(x.storageAttestation.storePublicJwk.x);
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('noncanonical storage JWK y trailing bits fail closed',()=>{
 const x=fixture();
 x.storageAttestation.storePublicJwk.y=aliasedStorageCoordinate(x.storageAttestation.storePublicJwk.y);
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('canonical signed storage JWK remains reconciled but DENY-only',()=>{
 const out=inspect(fixture());
 assert.equal(out.reconciled,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


test('storage P-256 zero point is rejected before JWK import',()=>{
 const x=fixture();
 x.storageAttestation.storePublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.storageAttestation.storePublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('storage P-256 x coordinate equal to field prime is rejected',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 assert.equal(prime.length,32);
 x.storageAttestation.storePublicJwk.x=prime.toString('base64url');
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('storage P-256 y coordinate equal to field prime is rejected',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.storageAttestation.storePublicJwk.y=prime.toString('base64url');
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('storage P-256 off-curve near-zero point is rejected',()=>{
 const x=fixture();
 const y=Buffer.alloc(32);y[31]=1;
 x.storageAttestation.storePublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.storageAttestation.storePublicJwk.y=y.toString('base64url');
 denied(x,'INVALID_STORAGE_ATTESTATION');
});

test('authentic signed storage point satisfies P-256 curve but never authorizes',()=>{
 const out=inspect(fixture());
 assert.equal(out.reconciled,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


test('nonce reconciliation does not invoke signedReceipt envelope getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.signedReceipt,'envelope',{get(){
  calls++;throw Error('untrusted signed receipt envelope getter');
 }});
 denied(x,'INVALID_EVIDENCE');
 assert.equal(calls,0);
});

test('nonce reconciliation does not invoke nested receipt getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.signedReceipt.envelope,'receipt',{get(){
  calls++;throw Error('untrusted nested receipt getter');
 }});
 denied(x,'INVALID_EVIDENCE');
 assert.equal(calls,0);
});

test('nonce reconciliation rejects inherited nested receipt without reading it',()=>{
 const x=fixture();
 const envelope=x.signedReceipt.envelope;
 const receipt=envelope.receipt;
 delete envelope.receipt;
 Object.setPrototypeOf(envelope,{receipt});
 denied(x,'INVALID_EVIDENCE');
});

test('nonce reconciliation rejects signed receipt envelope with extra field',()=>{
 const x=fixture();
 x.signedReceipt.envelope.untrusted='shadow-claim';
 denied(x,'INVALID_EVIDENCE');
});

test('valid nested receipt snapshot stays reconciled but DENY-only',()=>{
 const out=inspect(fixture());
 assert.equal(out.reconciled,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.stateChanged,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
});


test('nonce reconciliation reads each signed receipt field exactly once',()=>{
 const x=fixture();const source=x.signedReceipt.envelope.receipt;
 const reads=new Map();
 x.signedReceipt.envelope.receipt=new Proxy(source,{
  getOwnPropertyDescriptor(target,property){
   reads.set(property,(reads.get(property)||0)+1);
   return Reflect.getOwnPropertyDescriptor(target,property);
  }
 });
 const out=inspect(x);
 assert.equal(out.reconciled,true,JSON.stringify(out));
 for(const field of Object.keys(source))
  assert.equal(reads.get(field),1,'field reread: '+field);
 assert.equal(out.authorization,'DENY');
});

test('nonce reconciliation rejects changing receipt descriptor before signature validation',()=>{
 const x=fixture();const receipt=x.signedReceipt.envelope.receipt;
 let nonceReads=0;
 x.signedReceipt.envelope.receipt=new Proxy(receipt,{
  getOwnPropertyDescriptor(target,property){
   const descriptor=Reflect.getOwnPropertyDescriptor(target,property);
   if(property==='nonceSha256'){
    nonceReads++;
    return {...descriptor,value:nonceReads===1?'e'.repeat(64):descriptor.value};
   }
   return descriptor;
  }
 });
 const out=inspect(x);
 assert.equal(out.reconciled,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(nonceReads,1);
});

test('nonce reconciliation does not invoke receipt field getter before snapshot',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.signedReceipt.envelope.receipt,'nonceSha256',{get(){
  calls++;throw Error('untrusted receipt field getter');
 }});
 denied(x,'INVALID_RECEIPT');
 assert.equal(calls,0);
});

test('single-snapshot storage receipt conflict remains fail-closed',()=>{
 const x=fixture();x.storageAttestation.snapshot.nonceSha256='f'.repeat(64);
 denied(x,'SIGNED_STORAGE_RECEIPT_CONFLICT');
});

test('single signed receipt snapshot preserves immutable DENY-only result',()=>{
 const result=inspect(fixture());
 assert.equal(result.reconciled,true,JSON.stringify(result));
 assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);
 assert.equal(result.releaseAllowed,false);
 assert.equal(Object.isFrozen(result),true);
 assert.equal(Object.isFrozen(result.unresolvedGates),true);
});


test('nonce reconciliation snapshots expected receipt fields once',()=>{
 const x=fixture();const expected=x.signedReceipt.expectedReceipt;
 const reads=new Map();
 x.signedReceipt.expectedReceipt=new Proxy(expected,{
  getOwnPropertyDescriptor(target,property){
   reads.set(property,(reads.get(property)||0)+1);
   return Reflect.getOwnPropertyDescriptor(target,property);
  }
 });
 const out=inspect(x);
 assert.equal(out.reconciled,true,JSON.stringify(out));
 for(const field of Object.keys(expected))
  assert.equal(reads.get(field),1,'expected receipt field reread: '+field);
 assert.equal(out.authorization,'DENY');
});

test('nonce reconciliation denies changing expected receipt descriptor on first read',()=>{
 const x=fixture();const expected=x.signedReceipt.expectedReceipt;
 let nonceReads=0;
 x.signedReceipt.expectedReceipt=new Proxy(expected,{
  getOwnPropertyDescriptor(target,property){
   const descriptor=Reflect.getOwnPropertyDescriptor(target,property);
   if(property==='nonceSha256'){
    nonceReads++;
    return {...descriptor,value:nonceReads===1?'e'.repeat(64):descriptor.value};
   }
   return descriptor;
  }
 });
 denied(x,'SIGNED_RECEIPT_RECEIPT_EXPECTATION_MISMATCH');
 assert.equal(nonceReads,1);
});

test('nonce reconciliation never invokes expected nonce getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.signedReceipt.expectedReceipt,'nonceSha256',{get(){
  calls++;throw Error('untrusted expectation getter');
 }});
 denied(x,'SIGNED_RECEIPT_INVALID_RECEIPT_EVIDENCE');
 assert.equal(calls,0);
});

test('nonce reconciliation rejects inherited expected receipt fields',()=>{
 const x=fixture();const expected=x.signedReceipt.expectedReceipt;
 const nonceSha256=expected.nonceSha256;
 delete expected.nonceSha256;
 Object.setPrototypeOf(expected,{nonceSha256});
 denied(x,'SIGNED_RECEIPT_INVALID_RECEIPT_EVIDENCE');
});

test('valid expected receipt snapshot preserves immutable DENY-only result',()=>{
 const out=inspect(fixture());
 assert.equal(out.reconciled,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});
