import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';

export const ROSTER_CHECKPOINT_SCHEMA='palaco-citadel-roster-checkpoint-witness-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-ROSTER-CHECKPOINT-WITNESS-V1\n');
const EXPECTED=['registryKey','generation','rosterSha256','checkpointSequence'];
const ENVELOPE=['checkpoint','witnessId','witnessPublicJwk','witnessFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const P256_ORDER=BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const P256_FIELD=BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
const P256_B=BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const modField=value=>((value%P256_FIELD)+P256_FIELD)%P256_FIELD;
function canonicalWitnessSignature(bytes){
 if(bytes.length<8||bytes.length>72||bytes[0]!==0x30||bytes[1]!==bytes.length-2)return false;
 let offset=2;
 for(let i=0;i<2;i++){
  if(offset+2>bytes.length||bytes[offset]!==0x02)return false;
  const length=bytes[offset+1];offset+=2;
  if(length<1||length>33||offset+length>bytes.length)return false;
  const first=bytes[offset],second=length>1?bytes[offset+1]:0;
  if((first&0x80)||(length>1&&first===0&&!(second&0x80))||
     (length===33&&first!==0)||(length===1&&first===0))return false;
  let scalar=0n;
  for(let j=0;j<length;j++)scalar=(scalar<<8n)|BigInt(bytes[offset+j]);
  if(scalar===0n||scalar>=P256_ORDER)return false;
  offset+=length;
 }
 return offset===bytes.length;
}
const deny=reason=>Object.freeze({schema:ROSTER_CHECKPOINT_SCHEMA,checkpointVerified:false,reason,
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
  if(!envelope||!checkpoint||!id(envelope.witnessId)||
   !hex(envelope.witnessFingerprint)||!id(checkpoint.registryKey)||
   !sequence(checkpoint.generation)||!sequence(checkpoint.checkpointSequence)||
   !hex(checkpoint.rosterSha256)||
   typeof envelope.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,96}$/.test(envelope.signatureBase64Url))
   return deny('INVALID_CHECKPOINT');
  if(envelope.witnessId!==x.expectedWitnessId||
   envelope.witnessFingerprint!==x.expectedWitnessFingerprint)
   return deny('WITNESS_PIN_MISMATCH');
  if(checkpoint.checkpointSequence<x.minimumCheckpointSequence)
   return deny('CHECKPOINT_ROLLBACK');
  const rosterInput=exact(x.rosterBoundCommit,['reconciliation','roster']);
  const roster=rosterInput&&exact(rosterInput.roster,
   ['envelope','expectedGovernorFingerprint','expectedRegistryKey',
    'expectedGeneration','expectedPreviousRosterSha256','priorRevokedSignerFingerprints']);
  const reconciliation=rosterInput&&exact(rosterInput.reconciliation,
   ['signedReceipt','storageAttestation','expectedStoreId','expectedStoreFingerprint',
    'minimumStoreVersion','expectedTransactionSha256']);
  if(!roster||!reconciliation)return deny('INVALID_ROSTER_BOUND_INPUT');
  // The receipt signer pin is consumed by both the upstream verifier and
  // distinct-key evaluation. Snapshot it once before either operation.
  const receipt=exact(reconciliation.signedReceipt,
   ['envelope','expectedReceipt','expectedSignerId','expectedSignerFingerprint']);
  if(!receipt)return deny('INVALID_ROSTER_BOUND_INPUT');
  const pinnedReconciliation={...reconciliation,signedReceipt:receipt};
  const bound=inspectRosterBoundNonceCommit({
   roster,reconciliation:pinnedReconciliation
  });
  if(!bound.verified)return deny('ROSTER_BOUND_'+bound.reason);
  if(checkpoint.registryKey!==roster.expectedRegistryKey||
   checkpoint.generation!==bound.rosterGeneration||
   checkpoint.rosterSha256!==bound.rosterSha256)
   return deny('CHECKPOINT_ROSTER_FORK');
  if([roster.expectedGovernorFingerprint,pinnedReconciliation.expectedStoreFingerprint,
      receipt.expectedSignerFingerprint].includes(x.expectedWitnessFingerprint))
   return deny('NON_DISTINCT_WITNESS_KEY');
  // Validate bounded DER before enumerating any untrusted witness key.
  const sig=Buffer.from(envelope.signatureBase64Url,'base64url');
  if(sig.toString('base64url')!==envelope.signatureBase64Url||
     !canonicalWitnessSignature(sig))
   return deny('INVALID_WITNESS_SIGNATURE_ENCODING');
  const jwk=exact(envelope.witnessPublicJwk,['kty','crv','x','y']);
  if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||
     typeof jwk.x!=='string'||typeof jwk.y!=='string'||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||!/^[A-Za-z0-9_-]{43}$/.test(jwk.y))
   return deny('INVALID_CHECKPOINT');
  const xBytes=Buffer.from(jwk.x,'base64url');
  const yBytes=Buffer.from(jwk.y,'base64url');
  if(xBytes.length!==32||yBytes.length!==32||
     xBytes.toString('base64url')!==jwk.x||
     yBytes.toString('base64url')!==jwk.y)
   return deny('INVALID_CHECKPOINT');
  // Canonical base64url does not prove that the claimed witness key is a
  // P-256 point. Validate the affine field bounds and curve before import.
  const pointX=BigInt('0x'+xBytes.toString('hex'));
  const pointY=BigInt('0x'+yBytes.toString('hex'));
  if(pointX>=P256_FIELD||pointY>=P256_FIELD||
     modField(pointY*pointY)!==
       modField(pointX*pointX*pointX-3n*pointX+P256_B))
   return deny('INVALID_CHECKPOINT');
  const publicKey=createPublicKey({format:'jwk',key:jwk});
  if(publicKey.asymmetricKeyType!=='ec'||
   publicKey.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex')!==
    x.expectedWitnessFingerprint)
   return deny('WITNESS_KEY_SUBSTITUTION');
   const signed=Buffer.from(JSON.stringify({checkpoint,witnessId:envelope.witnessId}));
  if(!verify('sha256',Buffer.concat([DOMAIN,signed]),publicKey,sig))
   return deny('INVALID_WITNESS_SIGNATURE');
  return Object.freeze({schema:ROSTER_CHECKPOINT_SCHEMA,checkpointVerified:true,
   checkpointSequence:checkpoint.checkpointSequence,rosterSha256:bound.rosterSha256,
   receiptSha256:bound.receiptSha256,
   unresolvedGates:Object.freeze(['INDEPENDENT_WITNESS_KEY_CUSTODY',
    'EXTERNALLY_DURABLE_CHECKPOINT_FLOOR','INDEPENDENT_ATTESTATION_FETCH',
    'TRUSTED_CLOCK_AND_FRESH_REVOCATION','INDEPENDENT_COMMIT_READ']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_CHECKPOINT');}
}
