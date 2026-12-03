import {inspectThenRecordGovernancePinnedCapsule} from './registry-pin-signed-issuer-trust-checkpoint.mjs';

export const VERIFIED_GOVERNANCE_CAS_ISSUANCE_SCHEMA=
 'palaco-citadel-verified-governance-cas-issuance-v1';
const HEX=/^[0-9a-f]{64}$/;
const DENY=reason=>Object.freeze({
 schema:VERIFIED_GOVERNANCE_CAS_ISSUANCE_SCHEMA,
 proofIssued:false,checkpointRecorded:false,reason,
 authorization:'DENY',trust:'NOT_ESTABLISHED',
 executionAllowed:false,releaseAllowed:false
});
function fields(record,names){
 if(!record||typeof record!=='object'||Array.isArray(record)||
    Object.getPrototypeOf(record)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(record);
 if(keys.length!==names.length||keys.some(k=>typeof k!=='string'||!names.includes(k)))
  return null;
 const copy={};
 for(const k of names){
  const d=Object.getOwnPropertyDescriptor(record,k);
  if(!d||!Object.hasOwn(d,'value'))return null;
  copy[k]=d.value;
 }
 return copy;
}
/**
 * Evidence-only adapter for the SQL governance-CAS HMAC issuer.
 * A verified signed governance checkpoint AND signed issuer capsule must
 * be recorded before the issuer capability can be called.
 * The issuer itself MUST independently reverify signatures in production:
 * this adapter is NOT a server-side P-256 enforcement boundary.
 */
export function inspectThenIssueVerifiedGovernanceCasMac(input,recordOnce,issueMac){
 try{
  if(typeof recordOnce!=='function'||typeof issueMac!=='function')
   return DENY('MISSING_CAPABILITY');
  const args=fields(input,['envelope','expectedCasRequest','checkpoint','expectedIssuerId',
   'expectedGovernanceFingerprint','minimumCheckpointSequence','minimumKeyVersion',
   'expectedPreviousCheckpointSha256']);
  const checkpoint=args&&fields(args.checkpoint,['claim','governancePublicJwk','signatureBase64Url']);
  const claim=checkpoint&&fields(checkpoint.claim,['schema','issuerId','issuerFingerprint',
   'keyVersion','revoked','checkpointSequence','previousCheckpointSha256']);
  if(!args||!checkpoint||!claim)return DENY('INVALID_CHECKPOINT_INPUT');
  // Freeze the independently copied transition fields before any callback.
  // Never read caller-owned getters or reconsult mutable records after verification.
  const proposal=Object.freeze({
   issuerId:claim.issuerId,
   governanceFingerprint:args.expectedGovernanceFingerprint,
   previousCheckpointSequence:claim.checkpointSequence-1,
   previousCheckpointSha256:claim.previousCheckpointSha256,
   checkpointSequence:claim.checkpointSequence,
   issuerFingerprint:claim.issuerFingerprint,
   keyVersion:claim.keyVersion,
   revoked:claim.revoked
  });
  let attempted=0,recordResult='NOT_CALLED';
  const verified=inspectThenRecordGovernancePinnedCapsule(input,receipt=>{
   attempted++;
   const response=recordOnce(receipt);
   if(response&&typeof response.then==='function'){
    recordResult='ASYNC_RECORDING';
    return 'DENY_UNCONFIRMED';
   }
   recordResult=response;
   return response;
  });
  if(!verified.verified||!verified.recorded)
   return DENY(recordResult==='ASYNC_RECORDING'?'ASYNC_RECORDING':
    'CHECKPOINT_'+(verified.reason||'RECORD_NOT_CONFIRMED'));
  if(attempted!==1)return DENY('UNEXPECTED_RECORD_COUNT');
  if(proposal.issuerId!==args.expectedIssuerId||
     proposal.governanceFingerprint!==args.expectedGovernanceFingerprint||
     proposal.previousCheckpointSha256!==args.expectedPreviousCheckpointSha256||
     !Number.isSafeInteger(proposal.previousCheckpointSequence)||
     proposal.previousCheckpointSequence<1||
     proposal.revoked!==false||
     proposal.issuerFingerprint!==args.checkpoint.claim.issuerFingerprint)
   return DENY('TRANSITION_BOUNDARY_MISMATCH');
  const transition=Object.freeze({...proposal,
   checkpointSha256:verified.checkpointSha256,
   capsuleSha256:verified.capsuleSha256});
  let proof;
  try{proof=issueMac(transition);}catch{return DENY('ISSUER_FAILURE');}
  if(typeof proof!=='string'||!HEX.test(proof))
   return DENY('INVALID_ISSUED_PROOF');
  return Object.freeze({
   schema:VERIFIED_GOVERNANCE_CAS_ISSUANCE_SCHEMA,
   proofIssued:true,checkpointRecorded:true,
   proofMacSha256:proof,checkpointSha256:transition.checkpointSha256,
   capsuleSha256:transition.capsuleSha256,
   unresolvedGates:Object.freeze([
    'ISSUER_PROCESS_INDEPENDENT_P256_REVERIFICATION',
    'PROTECTED_ISSUER_CREDENTIAL_AND_HMAC_KEY',
    'AUTHENTICATED_VERIFIER_ISSUER_CHANNEL',
    'EXTERNALLY_IMMUTABLE_CHECKPOINT_FLOOR',
    'POST_COMMIT_INDEPENDENT_READBACK']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',
   executionAllowed:false,releaseAllowed:false
  });
 }catch{return DENY('MALFORMED_UNTRUSTED_GOVERNANCE_INPUT');}
}
