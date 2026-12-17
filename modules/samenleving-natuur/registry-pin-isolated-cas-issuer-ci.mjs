#!/usr/bin/env node
// CI-only isolated issuer process. Ephemeral keys live in this process only.
import {createHash,createHmac,generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {inspectThenMintReverifiedCasProof} from './registry-pin-issuer-reverified-cas-proof.mjs';

const DOMAIN=Buffer.from('PALACO-CITADEL-ISOLATED-CAS-ISSUER-CI-V1\n');
const MAX_BYTES=256*1024;
const deny=reason=>({state:'DENY',reason,authorization:'DENY',trust:'NOT_ESTABLISHED'});
function strict(obj,keys){
 return obj!==null&&typeof obj==='object'&&!Array.isArray(obj)&&
  Object.getPrototypeOf(obj)===Object.prototype&&
  Object.keys(obj).length===keys.length&&
  Object.keys(obj).every(k=>keys.includes(k))&&
  keys.every(k=>Object.hasOwn(obj,k));
}
function reply(value){process.stdout.write(JSON.stringify(value)+'\n');}
async function main(){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1'||
  process.env.CITADEL_ISOLATED_ISSUER_CI_ONLY!=='1')
  return reply(deny('CI_ONLY'));
 let raw='';
 for await(const chunk of process.stdin){
  raw+=chunk;
  if(Buffer.byteLength(raw)>MAX_BYTES)return reply(deny('REQUEST_TOO_LARGE'));
 }
 let request;
 try{request=JSON.parse(raw);}catch{return reply(deny('INVALID_JSON'));}
 if(!strict(request,['schema','evidence'])||
  request.schema!=='palaco-citadel-isolated-cas-issuer-request-ci-v1')
  return reply(deny('INVALID_PROTOCOL'));
 const secret=randomBytes(32);
 const keys=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const pub=keys.publicKey.export({format:'jwk'});
 const publicJwk={kty:'EC',crv:'P-256',x:pub.x,y:pub.y};
 const fingerprint=createHash('sha256')
  .update(keys.publicKey.export({type:'spki',format:'der'})).digest('hex');
 let minted=0;
 const verified=inspectThenMintReverifiedCasProof(request.evidence,cas=>{
  minted++;
  const fields=['registryKey','attestorFingerprint','priorSequence',
   'priorAttestationSha256','expectedFloorRevision','nextSequence',
   'nextAttestationSha256'];
  if(!strict(cas,fields))throw Error('INVALID_CAS');
  const message=Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(cas))]);
  return createHmac('sha256',secret).update(message).digest('hex');
 });
 if(!verified.proofIssued||minted!==1)
  return reply(deny(verified.reason||'REVERIFICATION_FAILED'));
 const capsule={
  schema:'palaco-citadel-isolated-cas-issuer-capsule-ci-v1',
  casRequest:request.evidence.casRequest,
  proofMacSha256:verified.proofMacSha256,
  issuerFingerprint:fingerprint
 };
 const signatureBase64Url=sign('sha256',
  Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(capsule))]),keys.privateKey)
  .toString('base64url');
 reply({state:'ISSUED_EVIDENCE_ONLY',capsule,issuerPublicJwk:publicJwk,
  signatureBase64Url,authorization:'DENY',trust:'NOT_ESTABLISHED'});
}
main().catch(()=>reply(deny('ISSUER_PROCESS_FAILURE')));
