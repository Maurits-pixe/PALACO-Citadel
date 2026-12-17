import {createHash,createPublicKey,verify} from 'node:crypto';

export const PINNED_ISOLATED_CAS_CAPSULE_SCHEMA='palaco-citadel-pinned-isolated-cas-capsule-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-ISOLATED-CAS-ISSUER-CI-V1\n');
const ENVELOPE=['state','capsule','issuerPublicJwk','signatureBase64Url','authorization','trust'];
const CAPSULE=['schema','casRequest','proofMacSha256','issuerFingerprint'];
const CAS=['registryKey','attestorFingerprint','priorSequence','priorAttestationSha256',
 'expectedFloorRevision','nextSequence','nextAttestationSha256'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:PINNED_ISOLATED_CAS_CAPSULE_SCHEMA,
 capsuleVerified:false,recorded:false,reason,authorization:'DENY',
 trust:'NOT_ESTABLISHED',executionAllowed:false,releaseAllowed:false});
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
const registry=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
const b64=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{11,107}$/.test(x);
export function inspectPinnedIsolatedCasCapsule(input={},recordOnce){
 try{
  const args=exact(input,['envelope','expectedIssuerFingerprint','expectedCasRequest']);
  const envelope=args&&exact(args.envelope,ENVELOPE);
  const capsule=envelope&&exact(envelope.capsule,CAPSULE);
  const cas=capsule&&exact(capsule.casRequest,CAS);
  const expected=args&&exact(args.expectedCasRequest,CAS);
  const jwk=envelope&&exact(envelope.issuerPublicJwk,['kty','crv','x','y']);
  if(!args||!envelope||!capsule||!cas||!expected||!jwk||
   envelope.state!=='ISSUED_EVIDENCE_ONLY'||envelope.authorization!=='DENY'||
   envelope.trust!=='NOT_ESTABLISHED'||
   capsule.schema!=='palaco-citadel-isolated-cas-issuer-capsule-ci-v1'||
   !hex(capsule.proofMacSha256)||!hex(capsule.issuerFingerprint)||
   !hex(args.expectedIssuerFingerprint)||!b64(envelope.signatureBase64Url)||
   jwk.kty!=='EC'||jwk.crv!=='P-256'||!b64(jwk.x)||!b64(jwk.y)||
   !registry(cas.registryKey)||!hex(cas.attestorFingerprint)||
   !positive(cas.priorSequence)||!hex(cas.priorAttestationSha256)||
   !positive(cas.expectedFloorRevision)||!positive(cas.nextSequence)||
   !hex(cas.nextAttestationSha256)||
   !registry(expected.registryKey)||!hex(expected.attestorFingerprint)||
   !positive(expected.priorSequence)||!hex(expected.priorAttestationSha256)||
   !positive(expected.expectedFloorRevision)||!positive(expected.nextSequence)||
   !hex(expected.nextAttestationSha256))
   return deny('INVALID_CAPSULE');
  if(capsule.issuerFingerprint!==args.expectedIssuerFingerprint)
   return deny('ISSUER_PIN_MISMATCH');
  if(CAS.some(k=>cas[k]!==expected[k]))return deny('CAS_REQUEST_MISMATCH');
  const key=createPublicKey({format:'jwk',key:jwk});
  if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')
   return deny('INVALID_ISSUER_KEY');
  const fingerprint=createHash('sha256')
   .update(key.export({format:'der',type:'spki'})).digest('hex');
  if(fingerprint!==args.expectedIssuerFingerprint)
   return deny('ISSUER_KEY_SUBSTITUTION');
  const signature=Buffer.from(envelope.signatureBase64Url,'base64url');
  if(signature.length<8||signature.length>80||
   signature.toString('base64url')!==envelope.signatureBase64Url)
   return deny('INVALID_SIGNATURE_ENCODING');
  if(!verify('sha256',Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(capsule))]),key,signature))
   return deny('INVALID_CAPSULE_SIGNATURE');
  if(typeof recordOnce!=='function')return deny('MISSING_REPLAY_GUARD');
  const fingerprintSha256=createHash('sha256').update(DOMAIN)
   .update(JSON.stringify(capsule)).update(envelope.signatureBase64Url).digest('hex');
  const receipt=Object.freeze({capsuleSha256:fingerprintSha256,
   issuerFingerprint:args.expectedIssuerFingerprint,
   registryKey:cas.registryKey,
   nextSequence:cas.nextSequence,nextAttestationSha256:cas.nextAttestationSha256});
  const result=recordOnce(receipt);
  if(result!=='RECORDED_EVIDENCE_ONLY')
   return deny(result==='DENY_REPLAY'?'CAPSULE_REPLAY':'RECORD_NOT_CONFIRMED');
  return Object.freeze({schema:PINNED_ISOLATED_CAS_CAPSULE_SCHEMA,
   capsuleVerified:true,recorded:true,capsuleSha256:fingerprintSha256,
   unresolvedGates:Object.freeze([
    'EXTERNALLY_TRUSTED_ISSUER_KEY_PIN',
    'DATABASE_BACKED_DURABLE_REPLAY_GUARD',
    'DATABASE_VERIFIED_HMAC_PROOF',
    'INDEPENDENT_REMOTE_KEY_CUSTODY',
    'REVOCATION_AND_TRUSTED_COMMIT_READBACK']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_CAPSULE');}
}
