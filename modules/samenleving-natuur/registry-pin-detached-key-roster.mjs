import {createHash,createPublicKey,verify} from 'node:crypto';

export const DETACHED_KEY_ROSTER_SCHEMA='palaco-citadel-detached-reader-key-roster-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n');
const CLAIM=['schema','registryKey','generation','previousRosterSha256','activeSignerId',
 'activeSignerFingerprint','revokedSignerFingerprints'];
const ENVELOPE=['claim','governorPublicJwk','governorFingerprint','signatureBase64Url'];
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>({schema:DETACHED_KEY_ROSTER_SCHEMA,rosterValid:false,reason,
 trust:'NOT_ESTABLISHED',authorization:'DENY',executionAllowed:false,stateChanged:false,releaseAllowed:false});
function exact(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(o);
 if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))return null;
 const r={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(o,k);if(!d||!Object.hasOwn(d,'value'))return null;r[k]=d.value;}
 return r;
}
// Snapshot a bounded revocation set without getters, holes, inherited indices,
 // custom array properties or stateful index reads between checks and signature.
function fingerprintList(value){
 if(!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype||
    value.length>64)return null;
 const n=value.length,keys=Reflect.ownKeys(value);
 if(keys.length!==n+1||!keys.includes('length'))return null;
 const out=[];
 for(let i=0;i<n;i++){
  const descriptor=Object.getOwnPropertyDescriptor(value,String(i));
  if(!descriptor||!Object.hasOwn(descriptor,'value')||
     typeof descriptor.value!=='string'||!HEX.test(descriptor.value))return null;
  out.push(descriptor.value);
 }
 return out;
}
const hex=x=>typeof x==='string'&&HEX.test(x);
const id=x=>typeof x==='string'&&/^[a-z0-9-]{3,80}$/.test(x);
function publicKey(record){
 const jwk=exact(record,['kty','crv','x','y']);
 if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||typeof jwk.x!=='string'||
  typeof jwk.y!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(jwk.x)||
  !/^[A-Za-z0-9_-]{43}$/.test(jwk.y))return null;
 const key=createPublicKey({format:'jwk',key:jwk});
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')return null;
 return key;
}
function signature(e,key,data){
 if(typeof e.signatureBase64Url!=='string'||!/^[A-Za-z0-9_-]{11,107}$/.test(e.signatureBase64Url))return false;
 const raw=Buffer.from(e.signatureBase64Url,'base64url');
 return raw.length>=8&&raw.length<=80&&raw.toString('base64url')===e.signatureBase64Url&&
  verify('sha256',Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(data))]),key,raw);
}
function validateClaim(c){
 const revoked=c.revokedSignerFingerprints;
 return c.schema===DETACHED_KEY_ROSTER_SCHEMA&&id(c.registryKey)&&
  Number.isSafeInteger(c.generation)&&c.generation>0&&hex(c.previousRosterSha256)&&
  id(c.activeSignerId)&&hex(c.activeSignerFingerprint)&&
  Array.isArray(revoked)&&revoked.length<=64&&revoked.every(hex)&&
  new Set(revoked).size===revoked.length&&
  revoked.every((x,i)=>i===0||revoked[i-1]<x)&&
  !revoked.includes(c.activeSignerFingerprint);
}
export function computeDetachedRosterSha256(claim){
 const c=exact(claim,CLAIM);
 if(!c||!validateClaim(c))return null;
 return createHash('sha256').update(DOMAIN).update(JSON.stringify(c)).digest('hex');
}
/** Read-only, pinned governor validation; never authorizes signer operations. */
export function inspectDetachedKeyRoster(input={}){
 try{
  const x=exact(input,['envelope','expectedGovernorFingerprint','expectedRegistryKey',
   'expectedGeneration','expectedPreviousRosterSha256','priorRevokedSignerFingerprints']);
  const e=x&&exact(x.envelope,ENVELOPE);
  const rawClaim=e&&exact(e.claim,CLAIM);
  const revoked=rawClaim&&fingerprintList(rawClaim.revokedSignerFingerprints);
  const prior=x&&fingerprintList(x.priorRevokedSignerFingerprints);
  if(!rawClaim||!revoked||!prior)return deny('INVALID_KEY_ROSTER');
  const c={...rawClaim,revokedSignerFingerprints:revoked};
  if(!x||!e||!hex(x.expectedGovernorFingerprint)||!id(x.expectedRegistryKey)||
   !Number.isSafeInteger(x.expectedGeneration)||x.expectedGeneration<1||
   !hex(x.expectedPreviousRosterSha256)||!validateClaim(c)||
   !hex(e.governorFingerprint))return deny('INVALID_KEY_ROSTER');
  if(c.registryKey!==x.expectedRegistryKey||c.generation!==x.expectedGeneration||
   c.previousRosterSha256!==x.expectedPreviousRosterSha256)return deny('ROSTER_ROLLBACK_OR_FORK');
  if(e.governorFingerprint!==x.expectedGovernorFingerprint)return deny('GOVERNOR_PIN_MISMATCH');
  if(prior.some(fp=>!revoked.includes(fp)))
   return deny('REVOCATION_ROLLBACK');
  const key=publicKey(e.governorPublicJwk);
  if(!key||createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')!==
    x.expectedGovernorFingerprint)return deny('GOVERNOR_KEY_SUBSTITUTION');
  if(!signature(e,key,c))return deny('INVALID_ROSTER_SIGNATURE');
  return {schema:DETACHED_KEY_ROSTER_SCHEMA,rosterValid:true,
   rosterSha256:computeDetachedRosterSha256(c),generation:c.generation,
   activeSignerId:c.activeSignerId,activeSignerFingerprint:c.activeSignerFingerprint,
   revokedSignerFingerprints:[...c.revokedSignerFingerprints],
   unresolvedGates:['TRUSTED_INDEPENDENT_GOVERNOR_KEY_CUSTODY',
    'EXTERNAL_MONOTONIC_ROSTER_CHECKPOINT','FRESH_REVOCATION',
    'AUTHENTICATED_STORAGE_READER','DURABLE_COMMIT_ATTESTATION'],
   trust:'NOT_ESTABLISHED',authorization:'DENY',executionAllowed:false,stateChanged:false,
   releaseAllowed:false};
 }catch{return deny('MALFORMED_UNTRUSTED_ROSTER');}
}
