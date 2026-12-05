import {createHash} from 'node:crypto';
import {inspectChallengeBoundFloorReader} from './registry-pin-floor-reader-challenge.mjs';

export const NONCE_COMMIT_READBACK_SCHEMA='palaco-citadel-nonce-commit-readback-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-VERIFIED-CHALLENGE-CONSUMPTION-V1\n');
const HEX=/^[0-9a-f]{64}$/;
const RECEIPT=['state','nonceSha256','transactionId','readerFingerprint','challengeDigest'];
const ROW=['nonceSha256','registryKey','checkpointSequence','floorRevision',
 'rosterSha256','readerFingerprint','challengeDigest','transactionId'];
const INPUT=['signedChallenge','receipt','committedReadback','expectedTransactionId'];
const deny=reason=>Object.freeze({schema:NONCE_COMMIT_READBACK_SCHEMA,
 receiptMatched:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
 stateChanged:false,executionAllowed:false,releaseAllowed:false});
function exact(x,keys){
 if(!x||typeof x!=='object'||Array.isArray(x)||Object.getPrototypeOf(x)!==Object.prototype)
  return null;
 const names=Reflect.ownKeys(x);
 if(names.length!==keys.length||names.some(k=>typeof k!=='string'||!keys.includes(k)))return null;
 const result={};
 for(const k of keys){
  const d=Object.getOwnPropertyDescriptor(x,k);
  if(!d||!Object.hasOwn(d,'value'))return null;
  result[k]=d.value;
 }
 return result;
}
const hex=x=>typeof x==='string'&&HEX.test(x);
const pos=x=>Number.isSafeInteger(x)&&x>0;
const registry=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
/**
 * Read-only evidence correlation. A matching database row and transaction ID
 * are not a signed independent proof of commit. No mutation or authorization.
 */
export function inspectNonceCommitReadback(input={}){
 try{
  const x=exact(input,INPUT);
  const receipt=x&&exact(x.receipt,RECEIPT);
  const row=x&&exact(x.committedReadback,ROW);
  if(!x||!receipt||!row||!pos(x.expectedTransactionId)||
   receipt.state!=='CONSUMED_EVIDENCE_ONLY'||
   !hex(receipt.nonceSha256)||!pos(receipt.transactionId)||
   !hex(receipt.readerFingerprint)||!hex(receipt.challengeDigest)||
   !hex(row.nonceSha256)||!registry(row.registryKey)||
   !pos(row.checkpointSequence)||!pos(row.floorRevision)||
   !hex(row.rosterSha256)||!hex(row.readerFingerprint)||
   !hex(row.challengeDigest)||!pos(row.transactionId))
   return deny('INVALID_COMMIT_EVIDENCE');
  if(receipt.transactionId!==x.expectedTransactionId||
   row.transactionId!==x.expectedTransactionId)
   return deny('TRANSACTION_ID_MISMATCH');
  const verified=inspectChallengeBoundFloorReader(x.signedChallenge);
  if(!verified.challengeMatched)return deny('CHALLENGE_'+verified.reason);
  const claim=x.signedChallenge.challengeAttestation.claim;
  const reader=x.signedChallenge.signedFloorReader;
  const floor=reader.checkpointBinding.floorReadback;
  const digest=createHash('sha256').update(DOMAIN)
   .update(JSON.stringify(claim)).digest('hex');
  if(receipt.nonceSha256!==verified.requestNonceSha256||
   receipt.readerFingerprint!==reader.expectedReaderFingerprint||
   receipt.challengeDigest!==digest)return deny('RECEIPT_CHALLENGE_MISMATCH');
  if(row.nonceSha256!==receipt.nonceSha256||
   row.registryKey!==claim.registryKey||
   row.checkpointSequence!==verified.checkpointSequence||
   row.floorRevision!==verified.floorRevision||
   row.rosterSha256!==floor.rosterSha256||
   row.readerFingerprint!==receipt.readerFingerprint||
   row.challengeDigest!==receipt.challengeDigest)
   return deny('COMMITTED_ROW_MISMATCH');
  return Object.freeze({schema:NONCE_COMMIT_READBACK_SCHEMA,receiptMatched:true,
   nonceSha256:receipt.nonceSha256,transactionId:receipt.transactionId,
   challengeDigest:digest,
   unresolvedGates:Object.freeze(['INDEPENDENT_AUTHENTICATED_DATABASE_READ',
    'DATABASE_COMMIT_SIGNATURE_OR_EXTERNAL_TIMESTAMP',
    'INDEPENDENT_ISSUER_KEY_CUSTODY','ATOMIC_NONCE_COMMIT_AND_RECEIPT_DELIVERY',
    'EXTERNALLY_TRUSTED_WITNESS_AND_REVOCATION']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_COMMIT_EVIDENCE');}
}
