import {inspectWitnessedRosterCheckpoint} from './registry-pin-witnessed-roster-checkpoint.mjs';

export const CHECKPOINT_FLOOR_BINDING_SCHEMA='palaco-citadel-checkpoint-floor-binding-v1';
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:CHECKPOINT_FLOOR_BINDING_SCHEMA,
 matched:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
 stateChanged:false,executionAllowed:false,releaseAllowed:false});
function exact(value,fields){
 if(!value||typeof value!=='object'||Array.isArray(value)||
  Object.getPrototypeOf(value)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(value);
 if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const result={};
 for(const k of fields){
  const d=Object.getOwnPropertyDescriptor(value,k);
  if(!d||!Object.hasOwn(d,'value'))return null;
  result[k]=d.value;
 }
 return result;
}
const pos=n=>Number.isSafeInteger(n)&&n>0;
const id=s=>typeof s==='string'&&/^[a-z0-9-]{3,80}$/.test(s);
const hex=s=>typeof s==='string'&&HEX.test(s);
/**
 * Fail-closed verifier of a supplied database readback against an already
 * signed witness checkpoint. The caller MUST authenticate the readback.
 * No database/network I/O or state changes occur here.
 */
export function inspectCheckpointFloorBinding(input={}){
 try{
  const x=exact(input,['witnessedCheckpoint','floorReadback','expectedFloorRevision']);
  const witness=x&&exact(x.witnessedCheckpoint,['rosterBoundCommit','checkpointEnvelope',
   'expectedWitnessId','expectedWitnessFingerprint','minimumCheckpointSequence']);
  const floor=x&&exact(x.floorReadback,['registryKey','checkpointSequence',
   'rosterGeneration','rosterSha256','revision']);
  if(!witness||!floor||!pos(x.expectedFloorRevision)||
   !id(floor.registryKey)||!pos(floor.checkpointSequence)||
   !pos(floor.rosterGeneration)||!pos(floor.revision)||
   !hex(floor.rosterSha256))return deny('INVALID_FLOOR_EVIDENCE');
  if(floor.revision!==x.expectedFloorRevision)return deny('FLOOR_REVISION_MISMATCH');
  if(floor.checkpointSequence<witness.minimumCheckpointSequence)
   return deny('FLOOR_BELOW_PROTECTED_MINIMUM');
  // One descriptor-only snapshot is shared by the cryptographic witness
  // verifier and the floor comparison; untrusted getters and Proxy drift
  // cannot supply a different checkpoint during reconciliation.
  const envelope=exact(witness.checkpointEnvelope,
   ['checkpoint','witnessId','witnessPublicJwk','witnessFingerprint','signatureBase64Url']);
  const claim=envelope&&exact(envelope.checkpoint,
   ['registryKey','generation','rosterSha256','checkpointSequence']);
  if(!envelope||!claim)return deny('WITNESS_INVALID_CHECKPOINT');
  const w=inspectWitnessedRosterCheckpoint({
   ...witness,checkpointEnvelope:{...envelope,checkpoint:claim}
  });
  if(!w.checkpointVerified)return deny('WITNESS_'+w.reason);
  if(floor.registryKey!==claim.registryKey)return deny('FLOOR_REGISTRY_MISMATCH');
  if(floor.checkpointSequence>w.checkpointSequence)return deny('STALE_WITNESS_CHECKPOINT');
  if(floor.checkpointSequence<w.checkpointSequence)return deny('WITNESS_AHEAD_OF_COMMITTED_FLOOR');
  if(floor.rosterGeneration!==claim.generation||
   floor.rosterSha256!==w.rosterSha256)return deny('FLOOR_ROSTER_FORK');
  return Object.freeze({schema:CHECKPOINT_FLOOR_BINDING_SCHEMA,matched:true,
   checkpointSequence:floor.checkpointSequence,floorRevision:floor.revision,
   rosterSha256:floor.rosterSha256,receiptSha256:w.receiptSha256,
   unresolvedGates:Object.freeze(['AUTHENTICATED_INDEPENDENT_FLOOR_READ',
    'EXTERNALLY_PROTECTED_MONOTONIC_FLOOR','INDEPENDENT_WITNESS_KEY_CUSTODY',
    'TRUSTED_REVOCATION_FRESHNESS','PRODUCTION_STORAGE_ATTESTATION']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_FLOOR_EVIDENCE');}
}
