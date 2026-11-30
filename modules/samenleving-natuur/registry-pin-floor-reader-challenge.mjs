import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectSignedCheckpointFloorReader} from './registry-pin-signed-checkpoint-floor-reader.mjs';

export const FLOOR_READER_CHALLENGE_SCHEMA='palaco-citadel-floor-reader-challenge-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-FLOOR-READER-CHALLENGE-V1\n');
const CLAIM=['schema','registryKey','requestNonceSha256','floorRevision','floorRosterSha256','readerId','databaseRole','signedFloorReaderFingerprint'];
const EVIDENCE=['claim','signerPublicJwk','signerFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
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
/** The signed challenge is a REQUEST binding, not a persisted replay guard.
 * Caller supplies expected nonce, trust pin and signed reader claim.
 */
export function inspectChallengeBoundFloorReader(input={}){
 try{
  const x=record(input,['signedFloorReader','challengeAttestation',
   'expectedRequestNonceSha256','expectedChallengeSignerFingerprint']);
  const e=x&&record(x.challengeAttestation,EVIDENCE);
  const c=e&&record(e.claim,CLAIM);
  const jwk=e&&record(e.signerPublicJwk,['kty','crv','x','y']);
  if(!x||!e||!c||!jwk||!hex(x.expectedRequestNonceSha256)||
   !hex(x.expectedChallengeSignerFingerprint)||
   c.schema!==FLOOR_READER_CHALLENGE_SCHEMA||
   !id(c.registryKey)||!hex(c.requestNonceSha256)||!positive(c.floorRevision)||
   !hex(c.floorRosterSha256)||!id(c.readerId)||!role(c.databaseRole)||
   !hex(c.signedFloorReaderFingerprint)||!hex(e.signerFingerprint)||
   jwk.kty!=='EC'||jwk.crv!=='P-256'||typeof jwk.x!=='string'||
   typeof jwk.y!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||
   !/^[A-Za-z0-9_-]{43}$/.test(jwk.y)||
   typeof e.signatureBase64Url!=='string'||
   !/^[A-Za-z0-9_-]{11,107}$/.test(e.signatureBase64Url))
   return deny('INVALID_CHALLENGE');
  if(c.requestNonceSha256!==x.expectedRequestNonceSha256)
   return deny('CHALLENGE_NONCE_MISMATCH');
  if(e.signerFingerprint!==x.expectedChallengeSignerFingerprint)
   return deny('CHALLENGE_SIGNER_PIN_MISMATCH');
  const reader=x.signedFloorReader;
  const floor=reader?.checkpointBinding?.floorReadback;
  if(c.registryKey!==floor?.registryKey||
   c.floorRevision!==floor?.revision||
   c.floorRosterSha256!==floor?.rosterSha256||
   c.readerId!==reader?.expectedReaderId||
   c.databaseRole!==reader?.expectedDatabaseRole||
   c.signedFloorReaderFingerprint!==reader?.expectedReaderFingerprint)
   return deny('CHALLENGE_READER_EVIDENCE_CONFLICT');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
   createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')!==
    x.expectedChallengeSignerFingerprint)return deny('CHALLENGE_KEY_SUBSTITUTION');
  const bytes=Buffer.from(e.signatureBase64Url,'base64url');
  if(bytes.length<8||bytes.length>80||
   bytes.toString('base64url')!==e.signatureBase64Url)
   return deny('INVALID_CHALLENGE_SIGNATURE_ENCODING');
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
