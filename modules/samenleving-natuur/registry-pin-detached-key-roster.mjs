import {createHash,createPublicKey,verify} from 'node:crypto';
import {types as nodeTypes} from 'node:util';

export const DETACHED_KEY_ROSTER_SCHEMA='palaco-citadel-detached-reader-key-roster-v1';
// Preserve cryptographic input assembly when globally exposed Buffer
// factory methods are reassigned by unrelated runtime code.
const pinnedBufferFrom=Buffer.from;
const pinnedBufferConcat=Buffer.concat;
// Use a stable invocation primitive for original crypto and Buffer methods.
const pinnedApply=Reflect.apply;
// Resolve the genuine PublicKeyObject.export method once using the P-256
// standard generator point. A later prototype override must not forge the
// SPKI hash that pins the independent governor key.
const pinnedPublicKeyExport=Object.getPrototypeOf(createPublicKey({
 format:'jwk',
 key:{kty:'EC',crv:'P-256',
  x:'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY',
  y:'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU'}
})).export;
// Preserve canonical binary encodings if Buffer.prototype.toString is
// replaced after module initialization.
const pinnedBufferToString=Buffer.prototype.toString;
const encodeBuffer=(bytes,encoding)=>pinnedApply(pinnedBufferToString,bytes,[encoding]);
const DOMAIN=pinnedBufferFrom('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n');
// Preserve SHA-256 method identities against later Hash.prototype mutation.
const pinnedHashUpdate=createHash('sha256').update;
const pinnedHashDigest=createHash('sha256').digest;
function sha256Hex(...chunks){
 const h=createHash('sha256');
 for(let i=0;i<chunks.length;i++)pinnedApply(pinnedHashUpdate,h,[chunks[i]]);
 return pinnedApply(pinnedHashDigest,h,['hex']);
}
const CLAIM=['schema','registryKey','generation','previousRosterSha256','activeSignerId',
 'activeSignerFingerprint','revokedSignerFingerprints'];
const ENVELOPE=['claim','governorPublicJwk','governorFingerprint','signatureBase64Url'];
// Pin reflection primitives before untrusted runtime mutation. These are
// used to reject accessors and snapshot caller-owned object descriptors.
const pinnedHasOwn=Object.hasOwn;
const pinnedIsProxy=nodeTypes.isProxy;
const pinnedGetOwnPropertyDescriptor=Object.getOwnPropertyDescriptor;
const pinnedGetPrototypeOf=Object.getPrototypeOf;
const pinnedOwnKeys=Reflect.ownKeys;
const pinnedDefineProperty=Object.defineProperty;
// Denial and evidence objects must remain immutable even if a caller
// reassigns the globally visible freeze function after module import.
const pinnedFreeze=Object.freeze;
// Preserve the genuine array-brand check even if global Array.isArray is
// replaced; a forged predicate must not reclassify untrusted objects.
const pinnedIsArray=Array.isArray;
// Constructor globals may be replaced after module load; compare against
// the original ordinary-object and array prototype identities instead.
const pinnedObjectPrototype=Object.prototype;
const pinnedArrayPrototype=Array.prototype;
// Preserve numeric parsing used for P-256 coordinate and DER scalar checks.
const pinnedBigInt=BigInt;
// ASCII validators use character codes rather than mutable String/RegExp
// prototype methods. All supported alphabets are closed, bounded ranges.
// Code-unit comparisons avoid mutable String.prototype.charCodeAt.
// Every allowed character is a single ASCII UTF-16 code unit.
const digit=c=>c>='0'&&c<='9';
const lower=c=>c>='a'&&c<='z';
const upper=c=>c>='A'&&c<='Z';
function asciiIn(value,min,max,kind){
 if(typeof value!=='string'||value.length<min||value.length>max)return false;
 for(let i=0;i<value.length;i++){
  const c=value[i];
  if(kind==='hex'?(digit(c)||(c>='a'&&c<='f')):
     kind==='id'?(digit(c)||lower(c)||c==='-'):
     kind==='base64url'?(digit(c)||lower(c)||upper(c)||c==='-'||c==='_'):
     kind==='digit'?digit(c):false)continue;
  return false;
 }
 return true;
}
function hex(value){return asciiIn(value,64,64,'hex');}
function indexName(value){
 if(typeof value!=='string'||value.length===0||value.length>2)return false;
 if(value.length>1&&value[0]==='0')return false;
 return asciiIn(value,1,2,'digit');
}
const P256_ORDER=pinnedBigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const P256_FIELD=pinnedBigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
const P256_B=pinnedBigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const modField=value=>((value%P256_FIELD)+P256_FIELD)%P256_FIELD;
// Exact, nonnegative IEEE-754 integers without mutable Number.isSafeInteger.
const safeNonnegativeInteger=value=>typeof value==='number'&&
 value>=0&&value<=9007199254740991&&value%1===0;
// Strict DER with minimal positive, nonzero, in-range P-256 scalars.
function canonicalGovernorSignature(bytes){
 if(bytes.length<8||bytes.length>72||bytes[0]!==0x30||bytes[1]!==bytes.length-2)return false;
 let offset=2;
 for(let part=0;part<2;part++){
  if(offset+2>bytes.length||bytes[offset]!==0x02)return false;
  const length=bytes[offset+1];offset+=2;
  if(length<1||length>33||offset+length>bytes.length)return false;
  const first=bytes[offset],next=length>1?bytes[offset+1]:0;
  if((first&0x80)||(length>1&&first===0&&!(next&0x80))||
     (length===33&&first!==0)||(length===1&&first===0))return false;
  let scalar=0n;
  for(let i=0;i<length;i++)scalar=(scalar<<8n)|pinnedBigInt(bytes[offset+i]);
  if(scalar===0n||scalar>=P256_ORDER)return false;
  offset+=length;
 }
 return offset===bytes.length;
}
const deny=reason=>pinnedFreeze({schema:DETACHED_KEY_ROSTER_SCHEMA,rosterValid:false,reason,
 trust:'NOT_ESTABLISHED',authorization:'DENY',executionAllowed:false,stateChanged:false,releaseAllowed:false});
function exact(o,fields){
 if(!o||typeof o!=='object'||pinnedIsProxy(o)||pinnedIsArray(o)||
    pinnedGetPrototypeOf(o)!==pinnedObjectPrototype)return null;
 const keys=pinnedOwnKeys(o);
 if(keys.length!==fields.length)return null;
 for(let i=0;i<keys.length;i++){
  const key=keys[i];let found=false;
  if(typeof key!=='string')return null;
  for(let j=0;j<fields.length;j++)if(fields[j]===key){found=true;break;}
  if(!found)return null;
 }
 const r={};
 for(let i=0;i<fields.length;i++){const k=fields[i];const d=pinnedGetOwnPropertyDescriptor(o,k);if(!d||!pinnedHasOwn(d,'value'))return null;pinnedDefineProperty(r,k,{value:d.value,writable:true,enumerable:true,configurable:true});}
 return r;
}
// Snapshot a bounded revocation set without getters, holes, inherited indices,
 // custom array properties or stateful index reads between checks and signature.
function fingerprintList(value){
 if(!value||typeof value!=='object'||pinnedIsProxy(value)||
    !pinnedIsArray(value)||pinnedGetPrototypeOf(value)!==pinnedArrayPrototype)return null;
 // A Proxy may lie about .length through its get trap. Read the actual own
 // array length descriptor once, then use that fixed bound for enumeration.
 const lengthDescriptor=pinnedGetOwnPropertyDescriptor(value,'length');
 if(!lengthDescriptor||!pinnedHasOwn(lengthDescriptor,'value')||
    !safeNonnegativeInteger(lengthDescriptor.value)||
    lengthDescriptor.value>64)return null;
 const n=lengthDescriptor.value,keys=pinnedOwnKeys(value);
 // Count alone is insufficient: an extensible Proxy can replace an index
 // in ownKeys with an unrelated name while still supplying its descriptor.
 // Require exactly the canonical indexed own-property set plus length.
 if(keys.length!==n+1)return null;
 let hasLength=false;
 for(let i=0;i<keys.length;i++){
  const key=keys[i];
  if(key==='length'){hasLength=true;continue;}
  if(!indexName(key)||
     (+key)>=n)return null;
 }
 if(!hasLength)return null;
 const out=[];
 for(let i=0;i<n;i++){
  const descriptor=pinnedGetOwnPropertyDescriptor(value,`${i}`);
  if(!descriptor||!pinnedHasOwn(descriptor,'value')||
     !hex(descriptor.value))return null;
  // Define an own slot: an inherited numeric setter or overridden push
  // must never execute while snapshotting untrusted revocation history.
  pinnedDefineProperty(out,`${i}`, {value:descriptor.value,
   writable:true,enumerable:true,configurable:true});
 }
 return out;
}
// Rebuild immutable evidence without consulting a mutable array iterator.
function frozenFingerprintCopy(values){
 const copy=[];
 for(let i=0;i<values.length;i++)
  pinnedDefineProperty(copy,`${i}`, {value:values[i],
   writable:false,enumerable:true,configurable:false});
 return pinnedFreeze(copy);
}
// Pinned predecessor revocations must be canonical: ascending, without
// duplicates. Their absence cannot be inferred from a repeated entry.
function canonicalFingerprints(values){
 for(let i=1;i<values.length;i++)if(values[i-1]>=values[i])return false;
 return true;
}
function containsFingerprint(values,value){
 for(let i=0;i<values.length;i++)if(values[i]===value)return true;
 return false;
}
function revocationsPreserved(prior,current){
 for(let i=0;i<prior.length;i++)if(!containsFingerprint(current,prior[i]))return false;
 return true;
}
const id=x=>asciiIn(x,3,80,'id');
function publicKey(record){
 const jwk=exact(record,['kty','crv','x','y']);
 if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||typeof jwk.x!=='string'||
  typeof jwk.y!=='string'||!asciiIn(jwk.x,43,43,'base64url')||
  !asciiIn(jwk.y,43,43,'base64url'))return null;
 const xBytes=pinnedBufferFrom(jwk.x,'base64url');
 const yBytes=pinnedBufferFrom(jwk.y,'base64url');
 if(xBytes.length!==32||yBytes.length!==32||
    encodeBuffer(xBytes,'base64url')!==jwk.x||
    encodeBuffer(yBytes,'base64url')!==jwk.y)return null;
 // Reject out-of-field or off-curve affine points before importing the JWK.
 const pointX=pinnedBigInt('0x'+encodeBuffer(xBytes,'hex'));
 const pointY=pinnedBigInt('0x'+encodeBuffer(yBytes,'hex'));
 if(pointX>=P256_FIELD||pointY>=P256_FIELD||
    modField(pointY*pointY)!==
      modField(pointX*pointX*pointX-3n*pointX+P256_B))return null;
 const key=createPublicKey({format:'jwk',key:jwk});
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')return null;
 return key;
}
// Canonical, schema-specific JSON: only call after strict validation. All
// interpolated strings are constrained to ASCII schema/ID/hex alphabets.
// No toJSON hook, inherited serializer, iterator or mutable join is consulted.
function canonicalClaimJson(c){
 let out='{"schema":"'+c.schema+'","registryKey":"'+c.registryKey+
  '","generation":'+`${c.generation}`+
  ',"previousRosterSha256":"'+c.previousRosterSha256+
  '","activeSignerId":"'+c.activeSignerId+
  '","activeSignerFingerprint":"'+c.activeSignerFingerprint+
  '","revokedSignerFingerprints":[';
 const revoked=c.revokedSignerFingerprints;
 for(let i=0;i<revoked.length;i++){
  if(i!==0)out+=',';
  out+='"'+revoked[i]+'"';
 }
 return out+']}';
}
function signature(e,key,data,raw){
 return verify('sha256',pinnedBufferConcat([DOMAIN,pinnedBufferFrom(canonicalClaimJson(data))]),key,raw);
}
function validateClaim(c){
 const revoked=c.revokedSignerFingerprints;
 return c.schema===DETACHED_KEY_ROSTER_SCHEMA&&id(c.registryKey)&&
  safeNonnegativeInteger(c.generation)&&c.generation>0&&hex(c.previousRosterSha256)&&
  id(c.activeSignerId)&&hex(c.activeSignerFingerprint)&&
  pinnedIsArray(revoked)&&revoked.length<=64&&canonicalFingerprints(revoked)&&
  !containsFingerprint(revoked,c.activeSignerFingerprint);
}
export function computeDetachedRosterSha256(claim){
 try{
  const source=exact(claim,CLAIM);
  // Public hashing has the same untrusted-input boundary as verification:
  // never iterate caller-owned revocation arrays or invoke their accessors.
  const revoked=source&&fingerprintList(source.revokedSignerFingerprints);
  if(!revoked)return null;
  const c={...source,revokedSignerFingerprints:revoked};
  if(!validateClaim(c))return null;
  return sha256Hex(DOMAIN,canonicalClaimJson(c));
 }catch{return null;}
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
  if(!rawClaim||!revoked||!prior||!canonicalFingerprints(prior))
   return deny('INVALID_KEY_ROSTER');
  const c={...rawClaim,revokedSignerFingerprints:revoked};
  if(!x||!e||!hex(x.expectedGovernorFingerprint)||!id(x.expectedRegistryKey)||
   !safeNonnegativeInteger(x.expectedGeneration)||x.expectedGeneration<1||
   !hex(x.expectedPreviousRosterSha256)||!validateClaim(c)||
   !hex(e.governorFingerprint))return deny('INVALID_KEY_ROSTER');
  if(c.registryKey!==x.expectedRegistryKey||c.generation!==x.expectedGeneration||
   c.previousRosterSha256!==x.expectedPreviousRosterSha256)return deny('ROSTER_ROLLBACK_OR_FORK');
  if(e.governorFingerprint!==x.expectedGovernorFingerprint)return deny('GOVERNOR_PIN_MISMATCH');
  // A governance root must never double as any storage signer, including
  // a retired or revoked one. Check canonical snapshot history before JWK
  // import so key-role reuse fails closed at the trust boundary.
  if(c.activeSignerFingerprint===x.expectedGovernorFingerprint||
     containsFingerprint(revoked,x.expectedGovernorFingerprint)||
     containsFingerprint(prior,x.expectedGovernorFingerprint))
   return deny('NON_DISTINCT_GOVERNOR_SIGNER_KEY');
  if(!revocationsPreserved(prior,revoked))
   return deny('REVOCATION_ROLLBACK');
  // Malformed signature transport must be denied before inspecting the
  // caller-owned governor JWK or importing any public key.
  if(typeof e.signatureBase64Url!=='string'|| 
     !asciiIn(e.signatureBase64Url,11,96,'base64url'))
   return deny('INVALID_ROSTER_SIGNATURE_ENCODING');
  const raw=pinnedBufferFrom(e.signatureBase64Url,'base64url');
  if(encodeBuffer(raw,'base64url')!==e.signatureBase64Url||
     !canonicalGovernorSignature(raw))
   return deny('INVALID_ROSTER_SIGNATURE_ENCODING');
  const key=publicKey(e.governorPublicJwk);
  if(!key||sha256Hex(pinnedApply(pinnedPublicKeyExport,key,[{format:'der',type:'spki'}]))!==
    x.expectedGovernorFingerprint)return deny('GOVERNOR_KEY_SUBSTITUTION');
  if(!signature(e,key,c,raw))return deny('INVALID_ROSTER_SIGNATURE');
  // Bind positive evidence to the exact already-validated signed snapshot.
  // Never publish rosterValid:true with a missing or malformed digest.
  const rosterSha256=sha256Hex(DOMAIN,canonicalClaimJson(c));
  if(!hex(rosterSha256))return deny('ROSTER_DIGEST_UNAVAILABLE');
  return pinnedFreeze({schema:DETACHED_KEY_ROSTER_SCHEMA,rosterValid:true,
   rosterSha256,generation:c.generation,
   activeSignerId:c.activeSignerId,activeSignerFingerprint:c.activeSignerFingerprint,
   revokedSignerFingerprints:frozenFingerprintCopy(c.revokedSignerFingerprints),
   unresolvedGates:pinnedFreeze(['TRUSTED_INDEPENDENT_GOVERNOR_KEY_CUSTODY',
    'EXTERNAL_MONOTONIC_ROSTER_CHECKPOINT','FRESH_REVOCATION',
    'AUTHENTICATED_STORAGE_READER','DURABLE_COMMIT_ATTESTATION']),
   trust:'NOT_ESTABLISHED',authorization:'DENY',executionAllowed:false,stateChanged:false,
   releaseAllowed:false});
 }catch{return deny('MALFORMED_UNTRUSTED_ROSTER');}
}
