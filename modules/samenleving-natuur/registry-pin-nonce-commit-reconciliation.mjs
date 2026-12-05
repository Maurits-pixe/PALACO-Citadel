import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectSignedNonceRecoveryReceipt,SIGNED_NONCE_RECEIPT_SCHEMA} from './registry-pin-signed-nonce-recovery-receipt.mjs';

export const NONCE_COMMIT_RECONCILIATION_SCHEMA='palaco-citadel-nonce-commit-reconciliation-v1';
export const NONCE_STORAGE_ATTESTATION_SCHEMA='palaco-citadel-nonce-storage-attestation-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-NONCE-STORAGE-ATTESTATION-V1\n');
const ROW=['schema','registryKey','nonceSha256','readerId','epoch','anchorSha256','evidenceSha256','receiptSha256','transactionSha256','storeVersion','commitState'];
const ENVELOPE=['snapshot','storeId','storePublicJwk','expectedStoreFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const P256_ORDER=BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const P256_FIELD=BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
const P256_B=BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const modField=value=>((value%P256_FIELD)+P256_FIELD)%P256_FIELD;
// Require minimal, positive, nonzero, in-range P-256 DER INTEGERs.
function canonicalStorageSignature(signature){
 if(signature.length<8||signature.length>72||
    signature[0]!==0x30||signature[1]!==signature.length-2)return false;
 let offset=2;
 for(let part=0;part<2;part++){
  if(offset+2>signature.length||signature[offset]!==0x02)return false;
  const length=signature[offset+1];offset+=2;
  if(length<1||length>33||offset+length>signature.length)return false;
  const first=signature[offset],second=length>1?signature[offset+1]:0;
  if((first&0x80)||(length>1&&first===0&&!(second&0x80))||
     (length===33&&first!==0)||(length===1&&first===0))return false;
  let scalar=0n;
  for(let i=0;i<length;i++)scalar=(scalar<<8n)|BigInt(signature[offset+i]);
  if(scalar===0n||scalar>=P256_ORDER)return false;
  offset+=length;
 }
 return offset===signature.length;
}
const deny=reason=>Object.freeze({schema:NONCE_COMMIT_RECONCILIATION_SCHEMA,reconciled:false,reason,
 trust:'NOT_ESTABLISHED',authorization:'DENY',stateChanged:false,executionAllowed:false,releaseAllowed:false});
function exact(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(o);
 if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const data={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(o,k);if(!d||!Object.hasOwn(d,'value'))return null;data[k]=d.value;}
 return data;
}
const id=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
const hex=x=>typeof x==='string'&&HEX.test(x);
/** Caller-supplied signed storage attestation is evidence, never proof of an independently executed read. */
export function inspectNonceCommitReconciliation(input={}){
 try{
  const x=exact(input,['signedReceipt','storageAttestation','expectedStoreId','expectedStoreFingerprint',
   'minimumStoreVersion','expectedTransactionSha256']);
  if(!x||!id(x.expectedStoreId)||!hex(x.expectedStoreFingerprint)||
   !hex(x.expectedTransactionSha256)||!Number.isSafeInteger(x.minimumStoreVersion)||
   x.minimumStoreVersion<1)return deny('INVALID_INPUT');
  const receiptInput=exact(x.signedReceipt,['envelope','expectedReceipt','expectedSignerId','expectedSignerFingerprint']);
  // Snapshot the nested signed receipt envelope using own data descriptors.
  // Never perform an ordinary property read on caller-owned nested evidence.
  const receiptEnvelope=receiptInput&&exact(receiptInput.envelope,
   ['receipt','signerId','signerPublicJwk','expectedSignerFingerprint','signatureBase64Url']);
  const s=exact(x.storageAttestation,ENVELOPE);
  const row=s&&exact(s.snapshot,ROW);
  if(!receiptInput||!receiptEnvelope||!s||!row)return deny('INVALID_EVIDENCE');
  // Take one exact, plain-data snapshot of the receipt before verification.
  // The verifier and the storage reconciliation MUST consume identical fields,
  // even when caller-owned evidence is a stateful Proxy.
  const receipt=exact(receiptEnvelope.receipt,['schema','registryKey','nonceSha256','readerId',
   'epoch','anchorSha256','evidenceSha256','receiptSha256']);
  if(!receipt||receipt.schema!==SIGNED_NONCE_RECEIPT_SCHEMA)return deny('INVALID_RECEIPT');
  // Independently snapshot all caller-supplied expectation fields exactly once.
  // The verifier receives plain data, never a mutable expectedReceipt Proxy.
  const expectedReceipt=exact(receiptInput.expectedReceipt,
   ['registryKey','nonceSha256','readerId','epoch','anchorSha256','evidenceSha256']);
  if(!expectedReceipt)return deny('SIGNED_RECEIPT_INVALID_RECEIPT_EVIDENCE');
  const verified=inspectSignedNonceRecoveryReceipt({
   ...receiptInput,expectedReceipt,envelope:{...receiptEnvelope,receipt}
  });
  if(!verified.receiptValid)return deny('SIGNED_RECEIPT_'+verified.reason);
  if(row.schema!==NONCE_STORAGE_ATTESTATION_SCHEMA||
   !id(row.registryKey)||!id(row.readerId)||!id(s.storeId)||
   ![row.nonceSha256,row.anchorSha256,row.evidenceSha256,row.receiptSha256,
     row.transactionSha256].every(hex)||
   !Number.isSafeInteger(row.epoch)||row.epoch<1||
   !Number.isSafeInteger(row.storeVersion)||row.storeVersion<1||
   !hex(s.expectedStoreFingerprint)||
   typeof s.signatureBase64Url!=='string'||!/^[A-Za-z0-9_-]{11,96}$/.test(s.signatureBase64Url))
   return deny('INVALID_STORAGE_ATTESTATION');
  if(s.storeId!==x.expectedStoreId||s.expectedStoreFingerprint!==x.expectedStoreFingerprint)
   return deny('STORAGE_PIN_MISMATCH');
  if(s.expectedStoreFingerprint===receiptInput.expectedSignerFingerprint)
   return deny('NON_INDEPENDENT_SIGNER_KEY');
  if(row.storeVersion<x.minimumStoreVersion)return deny('STALE_STORE_VERSION');
  if(row.commitState!=='COMMITTED')return deny('NO_COMMITTED_STORAGE_RECEIPT');
  if(row.transactionSha256!==x.expectedTransactionSha256)return deny('TRANSACTION_PIN_MISMATCH');
  if(['registryKey','nonceSha256','readerId','epoch','anchorSha256',
   'evidenceSha256','receiptSha256'].some(k=>row[k]!==receipt[k]))
   return deny('SIGNED_STORAGE_RECEIPT_CONFLICT');
  // Malformed or aliased signature transport must fail before key import.
  const signature=Buffer.from(s.signatureBase64Url,'base64url');
  if(signature.toString('base64url')!==s.signatureBase64Url||
     !canonicalStorageSignature(signature))
   return deny('INVALID_STORAGE_SIGNATURE_ENCODING');
  // Never enumerate a caller-owned storage signer JWK before checking signature transport.
  const jwk=exact(s.storePublicJwk,['kty','crv','x','y']);
  if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||
     typeof jwk.x!=='string'||typeof jwk.y!=='string'||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.y))
   return deny('INVALID_STORAGE_ATTESTATION');
  const xBytes=Buffer.from(jwk.x,'base64url');
  const yBytes=Buffer.from(jwk.y,'base64url');
  if(xBytes.length!==32||yBytes.length!==32||
     xBytes.toString('base64url')!==jwk.x||
     yBytes.toString('base64url')!==jwk.y)
   return deny('INVALID_STORAGE_ATTESTATION');
  // Canonical base64url is not sufficient: the store key must be an
  // affine point on P-256, with coordinates inside the field bounds.
  const pointX=BigInt('0x'+xBytes.toString('hex'));
  const pointY=BigInt('0x'+yBytes.toString('hex'));
  if(pointX>=P256_FIELD||pointY>=P256_FIELD||
     modField(pointY*pointY)!==
       modField(pointX*pointX*pointX-3n*pointX+P256_B))
   return deny('INVALID_STORAGE_ATTESTATION');
  const key=createPublicKey({format:'jwk',key:jwk});
  const fingerprint=createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex');
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   fingerprint!==x.expectedStoreFingerprint)return deny('STORAGE_KEY_SUBSTITUTION');
  const signed=Buffer.from(JSON.stringify({snapshot:row,storeId:s.storeId}));
  if(!verify('sha256',Buffer.concat([DOMAIN,signed]),key,signature))
   return deny('INVALID_STORAGE_SIGNATURE');
  return Object.freeze({schema:NONCE_COMMIT_RECONCILIATION_SCHEMA,reconciled:true,
   receiptSha256:row.receiptSha256,transactionSha256:row.transactionSha256,
   observedStoreVersion:row.storeVersion,
   unresolvedGates:Object.freeze(['AUTHENTICATED_INDEPENDENT_STORAGE_READ',
    'PROOF_OF_SIGN_AFTER_DURABLE_COMMIT','TRUSTED_KEY_CUSTODY',
    'EXTERNALLY_PROTECTED_STORE_VERSION','FRESH_REVOCATION']),
   trust:'NOT_ESTABLISHED',authorization:'DENY',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_COMMIT_EVIDENCE');}
}
