import {inspectThenAdvanceAttestationFloor} from './registry-pin-verified-attestation-floor-advance.mjs';

export const VERIFIED_CAS_PROOF_ISSUANCE_SCHEMA='palaco-citadel-verified-cas-proof-issuance-v1';
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:VERIFIED_CAS_PROOF_ISSUANCE_SCHEMA,
 evidenceAdvanced:false,reason,trust:'NOT_ESTABLISHED',authorization:'DENY',
 stateChanged:false,executionAllowed:false,releaseAllowed:false});
/**
 * A fail-closed orchestration demonstration. The signed P-256 chain and the
 * monotonic predecessor are verified before the proof issuer is invoked.
 * Issuer and writer are separately supplied synchronous adapters. This
 * interface DOES NOT independently authenticate or isolate those adapters.
 */
export function inspectThenIssueAndAdvanceAttestationFloor(input,issueProof,advanceWithProof){
 if(typeof issueProof!=='function'||typeof advanceWithProof!=='function')
  return deny('MISSING_CAPABILITY');
 let attempted=false;
 let outcome='NOT_VERIFIED';
 let issued=false;
 const verification=inspectThenAdvanceAttestationFloor(input,request=>{
  attempted=true;
  try{
   const proof=issueProof(request);
   if(typeof proof!=='string'||!HEX.test(proof)){
    outcome='INVALID_ISSUED_PROOF';return 'DENY_ISSUED_PROOF';
   }
   issued=true;
   const writerRequest=Object.freeze({...request,proofMacSha256:proof});
   const result=advanceWithProof(writerRequest);
   if(result&&typeof result.then==='function'){
    outcome='ASYNCHRONOUS_WRITER';return 'DENY_UNCONFIRMED';
   }
   if(result!=='ADVANCED_EVIDENCE_ONLY'){
    outcome=result==='DENY_MAC_MISMATCH'?'WRITER_MAC_MISMATCH':
     result==='DENY_SEQUENCE_FORK'?'ATTESTATION_SEQUENCE_FORK':
     result==='DENY_STALE_PREDECESSOR'?'STALE_CONCURRENT_PREDECESSOR':
     result==='DENY_REPLAY'?'FLOOR_REPLAY':'FLOOR_COMMIT_NOT_CONFIRMED';
    return 'DENY_UNCONFIRMED';
   }
   outcome='ADVANCED_EVIDENCE_ONLY';
   return 'ADVANCED_EVIDENCE_ONLY';
  }catch{outcome='ISSUER_OR_WRITER_FAILURE';return 'DENY_UNCONFIRMED';}
 });
 if(!attempted)return deny(verification.reason||'VERIFICATION_FAILED');
 if(!verification.floorAdvanced)return deny(outcome);
 return Object.freeze({schema:VERIFIED_CAS_PROOF_ISSUANCE_SCHEMA,
 evidenceAdvanced:true,attestationSequence:verification.attestationSequence,
 attestationSha256:verification.attestationSha256,
 expectedNextRevision:verification.expectedNextRevision,
 issuerProofAccepted:issued,
 unresolvedGates:Object.freeze([
  'INDEPENDENT_ISSUER_SIDE_P256_VERIFICATION',
  'AUTHENTICATED_VERIFIER_TO_ISSUER_CHANNEL',
  'ISOLATED_MAC_KEY_CUSTODY',
  'DURABLE_EXTERNAL_MONOTONIC_ROOT',
  'POST_COMMIT_AUTHENTICATED_READBACK']),
 trust:'NOT_ESTABLISHED',authorization:'DENY',stateChanged:false,
 executionAllowed:false,releaseAllowed:false});
}
