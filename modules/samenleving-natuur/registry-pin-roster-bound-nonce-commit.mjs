import {inspectDetachedKeyRoster} from './registry-pin-detached-key-roster.mjs';
import {inspectNonceCommitReconciliation} from './registry-pin-nonce-commit-reconciliation.mjs';

export const ROSTER_BOUND_COMMIT_SCHEMA='palaco-citadel-roster-bound-commit-v1';
const deny=reason=>Object.freeze({schema:ROSTER_BOUND_COMMIT_SCHEMA,verified:false,reason,
 authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
 executionAllowed:false,releaseAllowed:false});
function exact(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)return null;
 const names=Reflect.ownKeys(o);
 if(names.length!==fields.length||names.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const result={};
 for(const name of fields){
  const descriptor=Object.getOwnPropertyDescriptor(o,name);
  if(!descriptor||!Object.hasOwn(descriptor,'value'))return null;
  result[name]=descriptor.value;
 }
 return result;
}
// Read only own data descriptors; never invoke getters embedded in untrusted
// storage attestations or signed receipt wrappers.
function ownData(o,name){
 if(!o||typeof o!=='object'||Array.isArray(o)||
    Object.getPrototypeOf(o)!==Object.prototype)return undefined;
 const descriptor=Object.getOwnPropertyDescriptor(o,name);
 return descriptor&&Object.hasOwn(descriptor,'value')?descriptor.value:undefined;
}
/** Composes two read-only checks, never an authorization to release or write. */
export function inspectRosterBoundNonceCommit(input={}){
 try{
  const x=exact(input,['reconciliation','roster']);
  const c=x&&exact(x.reconciliation,['signedReceipt','storageAttestation',
   'expectedStoreId','expectedStoreFingerprint','minimumStoreVersion','expectedTransactionSha256']);
  const r=x&&exact(x.roster,['envelope','expectedGovernorFingerprint',
   'expectedRegistryKey','expectedGeneration','expectedPreviousRosterSha256',
   'priorRevokedSignerFingerprints']);
  if(!c||!r)return deny('INVALID_INPUT');
  const roster=inspectDetachedKeyRoster(r);
  if(!roster.rosterValid)return deny('KEY_ROSTER_'+roster.reason);
  // A valid roster is not interchangeable with an unrelated storage signer.
  if(c.expectedStoreId!==roster.activeSignerId||
   c.expectedStoreFingerprint!==roster.activeSignerFingerprint)
   return deny('INACTIVE_STORAGE_SIGNER');
  const snapshot=ownData(c.storageAttestation,'snapshot');
  const expectedReceipt=ownData(c.signedReceipt,'expectedReceipt');
  if(ownData(snapshot,'registryKey')!==r.expectedRegistryKey||
     ownData(expectedReceipt,'registryKey')!==r.expectedRegistryKey)
   return deny('REGISTRY_BOUNDARY_MISMATCH');
  if(roster.revokedSignerFingerprints.includes(c.expectedStoreFingerprint))
   return deny('REVOKED_STORAGE_SIGNER');
  const result=inspectNonceCommitReconciliation(c);
  if(!result.reconciled)return deny('SIGNED_COMMIT_'+result.reason);
  return Object.freeze({schema:ROSTER_BOUND_COMMIT_SCHEMA,verified:true,
   receiptSha256:result.receiptSha256,transactionSha256:result.transactionSha256,
   rosterSha256:roster.rosterSha256,rosterGeneration:roster.generation,
   activeSignerId:roster.activeSignerId,
   unresolvedGates:Object.freeze(['INDEPENDENT_GOVERNOR_ROOT','EXTERNALLY_PROTECTED_ROSTER_FLOOR',
    'FRESH_REVOCATION','INDEPENDENT_STORAGE_READ','PROOF_OF_SIGN_AFTER_COMMIT']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_ROSTER_BOUND_COMMIT');}
}
