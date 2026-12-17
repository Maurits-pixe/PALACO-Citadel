import {createHash} from 'node:crypto';
import {inspectSignedNonceCommitAttestation} from './registry-pin-signed-nonce-commit-attestation.mjs';

export const VERIFIED_ATTESTATION_FLOOR_ADVANCE_SCHEMA='palaco-citadel-verified-attestation-floor-advance-v1';
const SNAPSHOT=['registryKey','attestorFingerprint','sequence','attestationSha256','revision'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:VERIFIED_ATTESTATION_FLOOR_ADVANCE_SCHEMA,
 floorAdvanced:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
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
const hex=x=>typeof x==='string'&&HEX.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const id=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
/**
 * Verifies entire P-256 attestation and nonce commit proof before calling
 * an externally provided atomic CAS floor updater. No authorization.
 */
export function inspectThenAdvanceAttestationFloor(input={},advance){
 try{
  const x=exact(input,['signedAttestation','floorSnapshot','expectedFloorRevision']);
  const floor=x&&exact(x.floorSnapshot,SNAPSHOT);
  if(!x||!floor||!id(floor.registryKey)||!hex(floor.attestorFingerprint)||
   !positive(floor.sequence)||!hex(floor.attestationSha256)||
   !positive(floor.revision)||!positive(x.expectedFloorRevision))
   return deny('INVALID_FLOOR_SNAPSHOT');
  if(floor.revision!==x.expectedFloorRevision)return deny('FLOOR_REVISION_MISMATCH');
  const verified=inspectSignedNonceCommitAttestation(x.signedAttestation);
  if(!verified.attestationVerified)return deny('ATTESTATION_'+verified.reason);
  const c=x.signedAttestation.attestation.claim;
  if(floor.registryKey!==c.registryKey||
   floor.attestorFingerprint!==x.signedAttestation.expectedAttestorFingerprint)
   return deny('FLOOR_ATTESTOR_PIN_MISMATCH');
  if(c.attestationSequence<=floor.sequence)return deny('FLOOR_SEQUENCE_ROLLBACK_OR_REPLAY');
  if(c.attestationSequence!==floor.sequence+1)return deny('FLOOR_SEQUENCE_GAP');
  if(typeof advance!=='function')return deny('MISSING_ATOMIC_CAS');
  const envelope=x.signedAttestation.attestation;
  const claim={...c};
  const key={...envelope.attestorPublicJwk};
  const envelopeHash=digest({claim,attestorPublicJwk:key,
   attestorFingerprint:envelope.attestorFingerprint,
   signatureBase64Url:envelope.signatureBase64Url});
  const request=Object.freeze({
   registryKey:floor.registryKey,attestorFingerprint:floor.attestorFingerprint,
   priorSequence:floor.sequence,priorAttestationSha256:floor.attestationSha256,
   expectedFloorRevision:floor.revision,nextSequence:c.attestationSequence,
   nextAttestationSha256:envelopeHash
  });
  const result=advance(request);
  if(result!=='ADVANCED_EVIDENCE_ONLY')
   return deny(result==='DENY_STALE_PREDECESSOR'?'STALE_CONCURRENT_PREDECESSOR':
    result==='DENY_SEQUENCE_FORK'?'ATTESTATION_SEQUENCE_FORK':'FLOOR_COMMIT_NOT_CONFIRMED');
  return Object.freeze({schema:VERIFIED_ATTESTATION_FLOOR_ADVANCE_SCHEMA,
   floorAdvanced:true,attestationSequence:c.attestationSequence,
   attestationSha256:envelopeHash,expectedNextRevision:floor.revision+1,
   unresolvedGates:Object.freeze([
    'INDEPENDENT_ATTESTATION_KEY_CUSTODY',
    'TRUSTED_AND_AUTHENTICATED_FLOOR_SNAPSHOT',
    'EXTERNALLY_IMMUTABLE_ANTI_ROLLBACK_ROOT',
    'DATABASE_BACKED_VERIFIER_AND_WRITER_CAPABILITY',
    'INDEPENDENT_POST_COMMIT_READBACK_AND_REVOCATION']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_OR_UNAVAILABLE_FLOOR');}
}
