import {inspectThenAdvanceAttestationFloor} from './registry-pin-verified-attestation-floor-advance.mjs';

export const ISSUER_REVERIFIED_CAS_PROOF_SCHEMA='palaco-citadel-issuer-reverified-cas-proof-v1';
const KEYS=['registryKey','attestorFingerprint','priorSequence',
 'priorAttestationSha256','expectedFloorRevision','nextSequence','nextAttestationSha256'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:ISSUER_REVERIFIED_CAS_PROOF_SCHEMA,
 proofIssued:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
 executionAllowed:false,releaseAllowed:false});
function exact(x,names){
 if(!x||typeof x!=='object'||Array.isArray(x)||Object.getPrototypeOf(x)!==Object.prototype)
  return null;
 const keys=Reflect.ownKeys(x);
 if(keys.length!==names.length||keys.some(k=>typeof k!=='string'||!names.includes(k)))return null;
 const out={};
 for(const k of names){
  const d=Object.getOwnPropertyDescriptor(x,k);
  if(!d||!Object.hasOwn(d,'value'))return null;
  out[k]=d.value;
 }
 return out;
}
/**
 * Issuer-side independent re-evaluation of supplied signed evidence and
 * the complete proposed CAS request. No proof can be minted on the
 * caller's assertion that an upstream verifier succeeded.
 *
 * The mintProof callback models the issuer-only protected HMAC facility.
 * It remains an injected capability; this code does NOT enforce transport
 * authentication, key isolation, external anti-rollback or a real DB commit.
 */
export function inspectThenMintReverifiedCasProof(input={},mintProof){
 try{
  const args=exact(input,['signedAttestation','floorSnapshot',
   'expectedFloorRevision','casRequest']);
  const offered=args&&exact(args.casRequest,KEYS);
  if(!args||!offered)return deny('INVALID_ISSUER_REQUEST');
  if(typeof mintProof!=='function')return deny('MISSING_ISSUER_CAPABILITY');
  let attempted=false,outcome='REVERIFICATION_NOT_COMPLETED',issuedProof;
  const verification=inspectThenAdvanceAttestationFloor({
   signedAttestation:args.signedAttestation,floorSnapshot:args.floorSnapshot,
   expectedFloorRevision:args.expectedFloorRevision
  },verifiedRequest=>{
   attempted=true;
   if(KEYS.some(k=>verifiedRequest[k]!==offered[k])){
    outcome='CAS_REQUEST_MISMATCH';return 'DENY_ISSUER_REQUEST';}
   const bound=Object.freeze({...verifiedRequest});
   try{
    const proof=mintProof(bound);
    if(typeof proof!=='string'||!HEX.test(proof)){
     outcome='INVALID_ISSUED_PROOF';return 'DENY_ISSUER_PROOF';}
    issuedProof=proof;
    return 'ADVANCED_EVIDENCE_ONLY';
   }catch{
    outcome='ISSUER_FAILURE';return 'DENY_ISSUER_FAILURE';
   }
  });
  if(!attempted)return deny(verification.reason||'REVERIFICATION_FAILED');
  if(!verification.floorAdvanced)return deny(outcome);
  return Object.freeze({schema:ISSUER_REVERIFIED_CAS_PROOF_SCHEMA,
   proofIssued:true,proofMacSha256:issuedProof,
   nextAttestationSha256:verification.attestationSha256,
   attestationSequence:verification.attestationSequence,
   unresolvedGates:Object.freeze([
    'SEPARATE_TRUSTED_ISSUER_EXECUTION_ENVIRONMENT',
    'PROTECTED_MAC_KEY_AND_AUTHENTICATED_CHANNEL',
    'EXTERNALLY_TRUSTED_MONOTONIC_FLOOR',
    'POST_COMMIT_INDEPENDENT_DATABASE_ATTESTATION']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_ISSUER_INPUT');}
}
