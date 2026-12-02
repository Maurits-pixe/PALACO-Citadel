import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectPinnedIsolatedCasCapsule} from './registry-pin-pinned-isolated-cas-capsule.mjs';

export const SIGNED_ISSUER_TRUST_CHECKPOINT_SCHEMA='palaco-citadel-signed-issuer-trust-checkpoint-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-SIGNED-ISSUER-TRUST-CHECKPOINT-V1\n');
const INPUT=['envelope','expectedCasRequest','checkpoint','expectedIssuerId',
 'expectedGovernanceFingerprint','minimumCheckpointSequence','minimumKeyVersion',
 'expectedPreviousCheckpointSha256'];
const CHECKPOINT=['claim','governancePublicJwk','signatureBase64Url'];
const CLAIM=['schema','issuerId','issuerFingerprint','keyVersion','revoked',
 'checkpointSequence','previousCheckpointSha256'];
const JWK=['kty','crv','x','y'];
const HEX=/^[0-9a-f]{64}$/;
const B64=/^[A-Za-z0-9_-]+$/;
const deny=reason=>Object.freeze({schema:SIGNED_ISSUER_TRUST_CHECKPOINT_SCHEMA,
 verified:false,recorded:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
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
const issuerId=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
function decode64(s){
 if(typeof s!=='string'||!B64.test(s)||s.length<11||s.length>107)return null;
 const data=Buffer.from(s,'base64url');
 return data.toString('base64url')===s?data:null;
}
/**
 * Independent governance signature must attest the issuer key pin and
 * the predecessor checkpoint hash. The checkpoint is evaluated BEFORE
 * passing the signed capsule to its existing P-256 verifier / replay guard.
 * No external trust root is created: governance pin and anti-rollback
 * checkpoint reference are supplied by the caller.
 */
export function inspectThenRecordGovernancePinnedCapsule(input={},recordOnce){
 try{
  const args=exact(input,INPUT);
  const checkpoint=args&&exact(args.checkpoint,CHECKPOINT);
  const claim=checkpoint&&exact(checkpoint.claim,CLAIM);
  const jwk=checkpoint&&exact(checkpoint.governancePublicJwk,JWK);
  if(!args||!checkpoint||!claim||!jwk||
   claim.schema!==SIGNED_ISSUER_TRUST_CHECKPOINT_SCHEMA||
   !issuerId(claim.issuerId)||!issuerId(args.expectedIssuerId)||
   !hex(claim.issuerFingerprint)||!hex(args.expectedGovernanceFingerprint)||
   !hex(claim.previousCheckpointSha256)||!hex(args.expectedPreviousCheckpointSha256)||
   !positive(claim.keyVersion)||!positive(claim.checkpointSequence)||
   !positive(args.minimumCheckpointSequence)||!positive(args.minimumKeyVersion)||
   typeof claim.revoked!=='boolean'||jwk.kty!=='EC'||jwk.crv!=='P-256'||
   !decode64(jwk.x)||!decode64(jwk.y))
   return deny('INVALID_SIGNED_CHECKPOINT');
  if(claim.issuerId!==args.expectedIssuerId)
   return deny('ISSUER_ID_MISMATCH');
  if(claim.checkpointSequence<args.minimumCheckpointSequence||
   claim.keyVersion<args.minimumKeyVersion)
   return deny('CHECKPOINT_ROLLBACK');
  if(claim.previousCheckpointSha256!==args.expectedPreviousCheckpointSha256)
   return deny('CHECKPOINT_PREDECESSOR_MISMATCH');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')
   return deny('INVALID_GOVERNANCE_KEY');
  const fingerprint=createHash('sha256')
   .update(key.export({format:'der',type:'spki'})).digest('hex');
  if(fingerprint!==args.expectedGovernanceFingerprint)
   return deny('GOVERNANCE_PIN_MISMATCH');
  const signature=decode64(checkpoint.signatureBase64Url);
  if(!signature||signature.length<8||signature.length>80)
   return deny('INVALID_CHECKPOINT_SIGNATURE_ENCODING');
  if(!verify('sha256',Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(claim))]),key,signature))
   return deny('INVALID_CHECKPOINT_SIGNATURE');
  if(claim.revoked)return deny('ISSUER_REVOKED');
  if(typeof recordOnce!=='function')return deny('MISSING_RECORD_CAPABILITY');
  const verified=inspectPinnedIsolatedCasCapsule({
   envelope:args.envelope,
   expectedIssuerFingerprint:claim.issuerFingerprint,
   expectedCasRequest:args.expectedCasRequest
  },recordOnce);
  if(!verified.capsuleVerified)
   return deny('CAPSULE_'+verified.reason);
  return Object.freeze({schema:SIGNED_ISSUER_TRUST_CHECKPOINT_SCHEMA,
   verified:true,recorded:true,capsuleSha256:verified.capsuleSha256,
   checkpointSha256:createHash('sha256').update(DOMAIN)
    .update(JSON.stringify(claim)).update(checkpoint.signatureBase64Url).digest('hex'),
   unresolvedGates:Object.freeze([
    'INDEPENDENT_GOVERNANCE_PIN_PROVISIONING',
    'EXTERNALLY_IMMUTABLE_CHECKPOINT_FLOOR',
    'TRUSTED_KEY_REVOCATION_DELIVERY',
    'DATABASE_VERIFIED_HMAC_AND_SIGNATURE',
    'INDEPENDENT_POST_COMMIT_PROOF']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_OR_UNAVAILABLE_TRUST_CHECKPOINT');}
}
