import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectCheckpointFloorBinding} from './registry-pin-checkpoint-floor-binding.mjs';

export const SIGNED_FLOOR_READER_SCHEMA='palaco-citadel-signed-floor-reader-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-SIGNED-FLOOR-READER-V1\n');
const ROW=['registryKey','checkpointSequence','rosterGeneration','rosterSha256','revision'];
const CLAIM=['schema','floorReadback','readerId','databaseRole','authMode'];
const ENVELOPE=['claim','readerPublicJwk','readerFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const P256_ORDER=BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const P256_FIELD=BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
const P256_B=BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const modField=value=>((value%P256_FIELD)+P256_FIELD)%P256_FIELD;
// Reject noncanonical DER and ECDSA r/s outside the valid P-256 group range.
function canonicalReaderSignature(bytes){
 if(bytes.length<8||bytes.length>72||bytes[0]!==0x30||
    bytes[1]!==bytes.length-2)return false;
 let offset=2;
 for(let part=0;part<2;part++){
  if(offset+2>bytes.length||bytes[offset]!==0x02)return false;
  const length=bytes[offset+1];offset+=2;
  if(length<1||length>33||offset+length>bytes.length)return false;
  const first=bytes[offset],next=length>1?bytes[offset+1]:0;
  if((first&0x80)||(length>1&&first===0&&!(next&0x80))||
     (length===33&&first!==0)||(length===1&&first===0))return false;
  let scalar=0n;
  for(let i=0;i<length;i++)scalar=(scalar<<8n)|BigInt(bytes[offset+i]);
  if(scalar===0n||scalar>=P256_ORDER)return false;
  offset+=length;
 }
 return offset===bytes.length;
}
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
  if(!x||!binding||!att||!claim||!row||!readback||
   !id(x.expectedReaderId)||!postgresRole(x.expectedDatabaseRole)||
   !hex(x.expectedReaderFingerprint)||!hex(att.readerFingerprint)||
   claim.schema!==SIGNED_FLOOR_READER_SCHEMA||!id(claim.readerId)||
   !postgresRole(claim.databaseRole)||claim.authMode!=='postgres-password-login'||
   !id(row.registryKey)||!positive(row.checkpointSequence)||
   !positive(row.rosterGeneration)||!positive(row.revision)||!hex(row.rosterSha256)||
   typeof att.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,96}$/.test(att.signatureBase64Url))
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
  // Transport, DER structure, and P-256 scalar validity must pass before
  // importing the claimed reader key or spending work on key fingerprints.
  const signature=Buffer.from(att.signatureBase64Url,'base64url');
  if(signature.toString('base64url')!==att.signatureBase64Url||
     !canonicalReaderSignature(signature))
   return deny('INVALID_READER_SIGNATURE_ENCODING');
  // Never enumerate a caller-supplied JWK before signature preflight.
  const jwk=exact(att.readerPublicJwk,['kty','crv','x','y']);
  if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||
     typeof jwk.x!=='string'||typeof jwk.y!=='string'||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.y))
   return deny('INVALID_READER_ATTESTATION');
  // Reject unused trailing-bit aliases of the same P-256 key coordinates.
  const xBytes=Buffer.from(jwk.x,'base64url');
  const yBytes=Buffer.from(jwk.y,'base64url');
  if(xBytes.length!==32||yBytes.length!==32||
     xBytes.toString('base64url')!==jwk.x||
     yBytes.toString('base64url')!==jwk.y)
   return deny('INVALID_READER_ATTESTATION');
  // Canonical encoding alone does not establish a valid EC point.
  // Reject out-of-field and off-curve P-256 reader keys before key import.
  const pointX=BigInt('0x'+xBytes.toString('hex'));
  const pointY=BigInt('0x'+yBytes.toString('hex'));
  if(pointX>=P256_FIELD||pointY>=P256_FIELD||
     modField(pointY*pointY)!==
       modField(pointX*pointX*pointX-3n*pointX+P256_B))
   return deny('INVALID_READER_ATTESTATION');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')!==
   x.expectedReaderFingerprint)return deny('READER_KEY_SUBSTITUTION');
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
