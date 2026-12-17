import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectSignedCheckpointFloorReader} from './registry-pin-signed-checkpoint-floor-reader.mjs';

export const FLOOR_READER_CHALLENGE_SCHEMA='palaco-citadel-floor-reader-challenge-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-FLOOR-READER-CHALLENGE-V1\n');
const CLAIM=['schema','registryKey','requestNonceSha256','floorRevision','floorRosterSha256','readerId','databaseRole','signedFloorReaderFingerprint'];
const EVIDENCE=['claim','signerPublicJwk','signerFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const P256_ORDER=BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const P256_FIELD=BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
const P256_B=BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const modField=v=>((v%P256_FIELD)+P256_FIELD)%P256_FIELD;
// Validate canonical DER SEQUENCE of two minimal P-256 ECDSA scalars.
function canonicalChallengeSignature(bytes){
 if(bytes.length<8||bytes.length>72||bytes[0]!==0x30||
    bytes[1]!==bytes.length-2)return false;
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
const deny=reason=>Object.freeze({schema:FLOOR_READER_CHALLENGE_SCHEMA,
 challengeMatched:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
 stateChanged:false,executionAllowed:false,releaseAllowed:false});
function record(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(o);
 if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const obj={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))return null;obj[k]=d.value;}
 return obj;
}
const hex=x=>typeof x==='string'&&HEX.test(x);
const id=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
const role=x=>typeof x==='string'&&/^[a-z_][a-z0-9_]{2,79}$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
// Read only own plain-object data properties from caller-supplied nested reader.
// Never invoke accessor methods while evaluating challenge-to-reader binding.
function ownData(o,name){
 if(!o||typeof o!=='object'||Array.isArray(o)||
    Object.getPrototypeOf(o)!==Object.prototype)return undefined;
 const descriptor=Object.getOwnPropertyDescriptor(o,name);
 return descriptor&&Object.hasOwn(descriptor,'value')?descriptor.value:undefined;
}
/** The signed challenge is a REQUEST binding, not a persisted replay guard.
 * Caller supplies expected nonce, trust pin and signed reader claim.
 */
export function inspectChallengeBoundFloorReader(input={}){
 try{
  const x=record(input,['signedFloorReader','challengeAttestation',
   'expectedRequestNonceSha256','expectedChallengeSignerFingerprint']);
  const e=x&&record(x.challengeAttestation,EVIDENCE);
  const c=e&&record(e.claim,CLAIM);
  if(!x||!e||!c||!hex(x.expectedRequestNonceSha256)||
   !hex(x.expectedChallengeSignerFingerprint)||
   c.schema!==FLOOR_READER_CHALLENGE_SCHEMA||
   !id(c.registryKey)||!hex(c.requestNonceSha256)||!positive(c.floorRevision)||
   !hex(c.floorRosterSha256)||!id(c.readerId)||!role(c.databaseRole)||
   !hex(c.signedFloorReaderFingerprint)||!hex(e.signerFingerprint)||
   typeof e.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,96}$/.test(e.signatureBase64Url))
   return deny('INVALID_CHALLENGE');
  if(c.requestNonceSha256!==x.expectedRequestNonceSha256)
   return deny('CHALLENGE_NONCE_MISMATCH');
  if(e.signerFingerprint!==x.expectedChallengeSignerFingerprint)
   return deny('CHALLENGE_SIGNER_PIN_MISMATCH');
  const reader=x.signedFloorReader;
  const binding=ownData(reader,'checkpointBinding');
  const floor=ownData(binding,'floorReadback');
  if(c.registryKey!==ownData(floor,'registryKey')||
   c.floorRevision!==ownData(floor,'revision')||
   c.floorRosterSha256!==ownData(floor,'rosterSha256')||
   c.readerId!==ownData(reader,'expectedReaderId')||
   c.databaseRole!==ownData(reader,'expectedDatabaseRole')||
   c.signedFloorReaderFingerprint!==ownData(reader,'expectedReaderFingerprint'))
   return deny('CHALLENGE_READER_EVIDENCE_CONFLICT');
  // Reject malformed signed challenges before public-key import.
  const bytes=Buffer.from(e.signatureBase64Url,'base64url');
  if(bytes.toString('base64url')!==e.signatureBase64Url||
     !canonicalChallengeSignature(bytes))
   return deny('INVALID_CHALLENGE_SIGNATURE_ENCODING');
  // Do not enumerate or inspect untrusted signer key objects before the
  // signed challenge has passed its bounded DER transport preflight.
  const jwk=record(e.signerPublicJwk,['kty','crv','x','y']);
  if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||
     typeof jwk.x!=='string'||typeof jwk.y!=='string'||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||
     !/^[A-Za-z0-9_-]{43}$/.test(jwk.y))
   return deny('INVALID_CHALLENGE');
  // Each 32-byte coordinate has exactly one canonical 43-character base64url
  // encoding. Reject unused trailing-bit aliases before key import/fingerprint.
  const xBytes=Buffer.from(jwk.x,'base64url');
  const yBytes=Buffer.from(jwk.y,'base64url');
  if(xBytes.length!==32||yBytes.length!==32||
     xBytes.toString('base64url')!==jwk.x||
     yBytes.toString('base64url')!==jwk.y)
   return deny('INVALID_CHALLENGE');
  // Enforce affine P-256 field bounds and curve membership independently
  // before handing a caller-supplied point to the crypto key importer.
  const pointX=BigInt('0x'+xBytes.toString('hex'));
  const pointY=BigInt('0x'+yBytes.toString('hex'));
  if(pointX>=P256_FIELD||pointY>=P256_FIELD||
     modField(pointY*pointY)!==
       modField(pointX*pointX*pointX-3n*pointX+P256_B))
   return deny('INVALID_CHALLENGE');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')!==
    x.expectedChallengeSignerFingerprint)return deny('CHALLENGE_KEY_SUBSTITUTION');
  if(!verify('sha256',Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(c))]),key,bytes))
   return deny('INVALID_CHALLENGE_SIGNATURE');
  const verified=inspectSignedCheckpointFloorReader(reader);
  if(!verified.readerEvidenceValid)return deny('SIGNED_READER_'+verified.reason);
  return Object.freeze({schema:FLOOR_READER_CHALLENGE_SCHEMA,
   challengeMatched:true,requestNonceSha256:c.requestNonceSha256,
   checkpointSequence:verified.checkpointSequence,floorRevision:verified.floorRevision,
   unresolvedGates:Object.freeze(['DURABLE_ATOMIC_NONCE_CONSUMPTION',
    'FRESHLY_PROVISIONED_INDEPENDENT_SIGNER','AUTHENTICATED_CHANNEL_BINDING',
    'EXTERNALLY_PROTECTED_FLOOR','FRESH_REVOCATION']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_CHALLENGE');}
}
