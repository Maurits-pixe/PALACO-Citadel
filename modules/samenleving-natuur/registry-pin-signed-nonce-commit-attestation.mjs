import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectNonceCommitReadback} from './registry-pin-nonce-commit-readback.mjs';

export const SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA='palaco-citadel-signed-nonce-commit-attestation-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-SIGNED-NONCE-COMMIT-ATTESTATION-V1\n');
const CLAIM=['schema','registryKey','nonceSha256','transactionId','receiptSha256',
 'committedRowSha256','attestorId','attestationSequence'];
const ENVELOPE=['claim','attestorPublicJwk','attestorFingerprint','signatureBase64Url'];
const INPUT=['commitEvidence','attestation','expectedAttestorId',
 'expectedAttestorFingerprint','minimumAttestationSequence'];
const RECEIPT=['state','nonceSha256','transactionId','readerFingerprint','challengeDigest'];
const ROW=['nonceSha256','registryKey','checkpointSequence','floorRevision',
 'rosterSha256','readerFingerprint','challengeDigest','transactionId'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA,
 attestationVerified:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
 stateChanged:false,executionAllowed:false,releaseAllowed:false});
function exact(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)
  return null;
 const names=Reflect.ownKeys(o);
 if(names.length!==fields.length||names.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const copy={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))return null;copy[k]=d.value;}
 return copy;
}
const hex=x=>typeof x==='string'&&HEX.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const id=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
/**
 * Verifies an independently keyed signature over caller-provided commit
 * evidence; neither the actual PostgreSQL commit nor key custody is attested.
 */
export function inspectSignedNonceCommitAttestation(input={}){
 try{
  const x=exact(input,INPUT);
  const a=x&&exact(x.attestation,ENVELOPE);
  const c=a&&exact(a.claim,CLAIM);
  const jwk=a&&exact(a.attestorPublicJwk,['kty','crv','x','y']);
  const e=x&&exact(x.commitEvidence,
   ['signedChallenge','receipt','committedReadback','expectedTransactionId']);
  const receipt=e&&exact(e.receipt,RECEIPT);
  const row=e&&exact(e.committedReadback,ROW);
  if(!x||!a||!c||!jwk||!e||!receipt||!row||
   !id(x.expectedAttestorId)||!hex(x.expectedAttestorFingerprint)||
   !positive(x.minimumAttestationSequence)||c.schema!==SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA||
   !id(c.registryKey)||!id(c.attestorId)||!hex(c.nonceSha256)||
   !positive(c.transactionId)||!hex(c.receiptSha256)||!hex(c.committedRowSha256)||
   !positive(c.attestationSequence)||!hex(a.attestorFingerprint)||
   jwk.kty!=='EC'||jwk.crv!=='P-256'||typeof jwk.x!=='string'||
   typeof jwk.y!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||
   !/^[A-Za-z0-9_-]{43}$/.test(jwk.y)||
   typeof a.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,107}$/.test(a.signatureBase64Url))
   return deny('INVALID_ATTESTATION');
  if(c.attestorId!==x.expectedAttestorId||
   a.attestorFingerprint!==x.expectedAttestorFingerprint)
   return deny('ATTESTOR_PIN_MISMATCH');
  if(c.attestationSequence<x.minimumAttestationSequence)
   return deny('ATTESTATION_SEQUENCE_ROLLBACK');
  if(c.registryKey!==row.registryKey||c.nonceSha256!==receipt.nonceSha256||
   c.transactionId!==e.expectedTransactionId||
   c.receiptSha256!==digest(receipt)||c.committedRowSha256!==digest(row))
   return deny('ATTESTED_COMMIT_EVIDENCE_MISMATCH');
  const verified=inspectNonceCommitReadback(e);
  if(!verified.receiptMatched)return deny('COMMIT_'+verified.reason);
  const expectedKeyReuse=[
   e.signedChallenge?.expectedChallengeSignerFingerprint,
   e.signedChallenge?.signedFloorReader?.expectedReaderFingerprint,
   e.signedChallenge?.signedFloorReader?.checkpointBinding?.witnessedCheckpoint?.expectedWitnessFingerprint,
   e.signedChallenge?.signedFloorReader?.checkpointBinding?.witnessedCheckpoint?.rosterBoundCommit?.roster?.expectedGovernorFingerprint,
   e.signedChallenge?.signedFloorReader?.checkpointBinding?.witnessedCheckpoint?.rosterBoundCommit?.reconciliation?.expectedStoreFingerprint
  ];
  if(expectedKeyReuse.includes(x.expectedAttestorFingerprint))
   return deny('REUSED_ATTESTOR_SIGNING_KEY');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')!==
   x.expectedAttestorFingerprint)return deny('ATTESTOR_KEY_SUBSTITUTION');
  const signature=Buffer.from(a.signatureBase64Url,'base64url');
  if(signature.length<8||signature.length>80||
   signature.toString('base64url')!==a.signatureBase64Url)
   return deny('INVALID_ATTESTATION_SIGNATURE_ENCODING');
  if(!verify('sha256',Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(c))]),key,signature))
   return deny('INVALID_ATTESTATION_SIGNATURE');
  return Object.freeze({schema:SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA,
   attestationVerified:true,nonceSha256:c.nonceSha256,transactionId:c.transactionId,
   attestationSequence:c.attestationSequence,attestorId:c.attestorId,
   unresolvedGates:Object.freeze([
    'INDEPENDENT_ATTESTOR_KEY_CUSTODY','AUTHENTICATED_INDEPENDENT_DATABASE_READ',
    'PROTECTED_MONOTONIC_ATTESTATION_SEQUENCE','EXTERNALLY_TRUSTED_WITNESS_AND_REVOCATION',
    'PROOF_OF_DURABLE_POSTGRESQL_COMMIT']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_ATTESTATION');}
}
