import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';

export const ROSTER_CHECKPOINT_SCHEMA='palaco-citadel-roster-checkpoint-witness-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-ROSTER-CHECKPOINT-WITNESS-V1\n');
const EXPECTED=['registryKey','generation','rosterSha256','checkpointSequence'];
const ENVELOPE=['checkpoint','witnessId','witnessPublicJwk','witnessFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>({schema:ROSTER_CHECKPOINT_SCHEMA,checkpointVerified:false,reason,
 authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
 executionAllowed:false,releaseAllowed:false});
function exact(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(o);
 if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const result={};
 for(const key of fields){const d=Object.getOwnPropertyDescriptor(o,key);
  if(!d||!Object.hasOwn(d,'value'))return null;result[key]=d.value;}
 return result;
}
const hex=s=>typeof s==='string'&&HEX.test(s);
const id=s=>typeof s==='string'&&/^[a-z0-9-]{3,80}$/.test(s);
const sequence=n=>Number.isSafeInteger(n)&&n>0;
/** Verifies a separate signed *claim* about a roster checkpoint.
 * The witness key and the monotonic floor must be anchored outside the caller.
 */
export function inspectWitnessedRosterCheckpoint(input={}){
 try{
  const x=exact(input,['rosterBoundCommit','checkpointEnvelope','expectedWitnessId',
   'expectedWitnessFingerprint','minimumCheckpointSequence']);
  if(!x||!id(x.expectedWitnessId)||!hex(x.expectedWitnessFingerprint)||
   !sequence(x.minimumCheckpointSequence))return deny('INVALID_INPUT');
  const envelope=exact(x.checkpointEnvelope,ENVELOPE);
  const checkpoint=envelope&&exact(envelope.checkpoint,EXPECTED);
  const jwk=envelope&&exact(envelope.witnessPublicJwk,['kty','crv','x','y']);
  if(!envelope||!checkpoint||!jwk||!id(envelope.witnessId)||
   !hex(envelope.witnessFingerprint)||!id(checkpoint.registryKey)||
   !sequence(checkpoint.generation)||!sequence(checkpoint.checkpointSequence)||
   !hex(checkpoint.rosterSha256)||jwk.kty!=='EC'||jwk.crv!=='P-256'||
   typeof jwk.x!=='string'||typeof jwk.y!=='string'||
   !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||!/^[A-Za-z0-9_-]{43}$/.test(jwk.y)||
   typeof envelope.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,107}$/.test(envelope.signatureBase64Url))
   return deny('INVALID_CHECKPOINT');
  if(envelope.witnessId!==x.expectedWitnessId||
   envelope.witnessFingerprint!==x.expectedWitnessFingerprint)
   return deny('WITNESS_PIN_MISMATCH');
  if(checkpoint.checkpointSequence<x.minimumCheckpointSequence)
   return deny('CHECKPOINT_ROLLBACK');
  const rosterInput=exact(x.rosterBoundCommit,['reconciliation','roster']);
  if(!rosterInput)return deny('INVALID_ROSTER_BOUND_INPUT');
  const bound=inspectRosterBoundNonceCommit(rosterInput);
  if(!bound.verified)return deny('ROSTER_BOUND_'+bound.reason);
  const registry=rosterInput.roster?.expectedRegistryKey;
  if(checkpoint.registryKey!==registry||
   checkpoint.generation!==bound.rosterGeneration||
   checkpoint.rosterSha256!==bound.rosterSha256)
   return deny('CHECKPOINT_ROSTER_FORK');
  const governor=rosterInput.roster.expectedGovernorFingerprint;
  const storage=rosterInput.reconciliation.expectedStoreFingerprint;
  const receipt=rosterInput.reconciliation.signedReceipt?.expectedSignerFingerprint;
  if([governor,storage,receipt].includes(x.expectedWitnessFingerprint))
   return deny('NON_DISTINCT_WITNESS_KEY');
  const publicKey=createPublicKey({format:'jwk',key:jwk});
  if(publicKey.asymmetricKeyType!=='ec'||
   publicKey.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex')!==
    x.expectedWitnessFingerprint)
   return deny('WITNESS_KEY_SUBSTITUTION');
  const sig=Buffer.from(envelope.signatureBase64Url,'base64url');
  if(sig.length<8||sig.length>80||
   sig.toString('base64url')!==envelope.signatureBase64Url)
   return deny('INVALID_WITNESS_SIGNATURE_ENCODING');
  const signed=Buffer.from(JSON.stringify({checkpoint,witnessId:envelope.witnessId}));
  if(!verify('sha256',Buffer.concat([DOMAIN,signed]),publicKey,sig))
   return deny('INVALID_WITNESS_SIGNATURE');
  return {schema:ROSTER_CHECKPOINT_SCHEMA,checkpointVerified:true,
   checkpointSequence:checkpoint.checkpointSequence,rosterSha256:bound.rosterSha256,
   receiptSha256:bound.receiptSha256,
   unresolvedGates:['INDEPENDENT_WITNESS_KEY_CUSTODY',
    'EXTERNALLY_DURABLE_CHECKPOINT_FLOOR','INDEPENDENT_ATTESTATION_FETCH',
    'TRUSTED_CLOCK_AND_FRESH_REVOCATION','INDEPENDENT_COMMIT_READ'],
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false};
 }catch{return deny('MALFORMED_UNTRUSTED_CHECKPOINT');}
}
