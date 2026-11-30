import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectCheckpointFloorBinding} from './registry-pin-checkpoint-floor-binding.mjs';

export const SIGNED_FLOOR_READER_SCHEMA='palaco-citadel-signed-floor-reader-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-SIGNED-FLOOR-READER-V1\n');
const ROW=['registryKey','checkpointSequence','rosterGeneration','rosterSha256','revision'];
const CLAIM=['schema','floorReadback','readerId','databaseRole','authMode'];
const ENVELOPE=['claim','readerPublicJwk','readerFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:SIGNED_FLOOR_READER_SCHEMA,
 readerEvidenceValid:false,reason,trust:'NOT_ESTABLISHED',authorization:'DENY',
 executionAllowed:false,releaseAllowed:false,stateChanged:false});
function exact(x,fields){
 if(!x||typeof x!=='object'||Array.isArray(x)||Object.getPrototypeOf(x)!==Object.prototype)return null;
 const names=Reflect.ownKeys(x);
 if(names.length!==fields.length||names.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const out={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);
  if(!d||!Object.hasOwn(d,'value'))return null;out[k]=d.value;}
 return out;
}
const id=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
const hex=x=>typeof x==='string'&&HEX.test(x);
const postgresRole=x=>typeof x==='string'&&/^[a-z_][a-z0-9_]{2,79}$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
/** Inspects a signed CLAIM of an authenticated floor readback. It cannot
 * authenticate a PostgreSQL session, signer custody, or independent storage.
 */
export function inspectSignedCheckpointFloorReader(input={}){
 try{
  const x=exact(input,['checkpointBinding','readerAttestation','expectedReaderId',
   'expectedReaderFingerprint','expectedDatabaseRole']);
  const binding=x&&exact(x.checkpointBinding,['witnessedCheckpoint','floorReadback','expectedFloorRevision']);
  const att=x&&exact(x.readerAttestation,ENVELOPE);
  const claim=att&&exact(att.claim,CLAIM);
  const row=claim&&exact(claim.floorReadback,ROW);
  const readback=binding&&exact(binding.floorReadback,ROW);
  const jwk=att&&exact(att.readerPublicJwk,['kty','crv','x','y']);
  if(!x||!binding||!att||!claim||!row||!readback||!jwk||
   !id(x.expectedReaderId)||!postgresRole(x.expectedDatabaseRole)||
   !hex(x.expectedReaderFingerprint)||!hex(att.readerFingerprint)||
   claim.schema!==SIGNED_FLOOR_READER_SCHEMA||!id(claim.readerId)||
   !postgresRole(claim.databaseRole)||claim.authMode!=='postgres-password-login'||
   !id(row.registryKey)||!positive(row.checkpointSequence)||
   !positive(row.rosterGeneration)||!positive(row.revision)||!hex(row.rosterSha256)||
   jwk.kty!=='EC'||jwk.crv!=='P-256'||
   typeof jwk.x!=='string'||typeof jwk.y!=='string'||
   !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||!/^[A-Za-z0-9_-]{43}$/.test(jwk.y)||
   typeof att.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,107}$/.test(att.signatureBase64Url))
   return deny('INVALID_READER_ATTESTATION');
  if(claim.readerId!==x.expectedReaderId||claim.databaseRole!==x.expectedDatabaseRole||
   att.readerFingerprint!==x.expectedReaderFingerprint)
   return deny('READER_IDENTITY_PIN_MISMATCH');
  if(ROW.some(k=>row[k]!==readback[k]))return deny('SIGNED_READBACK_MISMATCH');
  const witness=binding.witnessedCheckpoint;
  const roster=witness?.rosterBoundCommit?.roster;
  const reconciliation=witness?.rosterBoundCommit?.reconciliation;
  const occupied=[witness?.expectedWitnessFingerprint,roster?.expectedGovernorFingerprint,
   reconciliation?.expectedStoreFingerprint,reconciliation?.signedReceipt?.expectedSignerFingerprint];
  if(occupied.includes(x.expectedReaderFingerprint))return deny('REUSED_READER_SIGNING_KEY');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')!==
   x.expectedReaderFingerprint)return deny('READER_KEY_SUBSTITUTION');
  const signature=Buffer.from(att.signatureBase64Url,'base64url');
  if(signature.length<8||signature.length>80||
   signature.toString('base64url')!==att.signatureBase64Url)
   return deny('INVALID_READER_SIGNATURE_ENCODING');
  if(!verify('sha256',Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(claim))]),key,signature))
   return deny('INVALID_READER_SIGNATURE');
  const result=inspectCheckpointFloorBinding(binding);
  if(!result.matched)return deny('FLOOR_'+result.reason);
  return Object.freeze({schema:SIGNED_FLOOR_READER_SCHEMA,readerEvidenceValid:true,
   checkpointSequence:result.checkpointSequence,floorRevision:result.floorRevision,
   rosterSha256:result.rosterSha256,readerId:claim.readerId,
   databaseRole:claim.databaseRole,
   unresolvedGates:Object.freeze(['INDEPENDENT_READER_ATTESTATION_KEY_CUSTODY',
    'CRYPTOGRAPHIC_PROOF_OF_PG_SESSION_IDENTITY','AUTHENTICATED_REMOTE_READ_CHANNEL',
    'EXTERNALLY_IMMUTABLE_CHECKPOINT_FLOOR','FRESH_REVOCATION']),
   trust:'NOT_ESTABLISHED',authorization:'DENY',executionAllowed:false,
   releaseAllowed:false,stateChanged:false});
 }catch{return deny('MALFORMED_UNTRUSTED_READER_ATTESTATION');}
}
