import {createHash} from 'node:crypto';
import {inspectChallengeBoundFloorReader} from './registry-pin-floor-reader-challenge.mjs';

export const VERIFIED_NONCE_CONSUMPTION_SCHEMA='palaco-citadel-verified-nonce-consumption-v1';
const CLAIM_DOMAIN=Buffer.from('PALACO-CITADEL-VERIFIED-CHALLENGE-CONSUMPTION-V1\n');
const deny=(reason)=>Object.freeze({schema:VERIFIED_NONCE_CONSUMPTION_SCHEMA,
 consumed:false,reason,authorization:'DENY',trust:'NOT_ESTABLISHED',
 executionAllowed:false,releaseAllowed:false});
/**
 * Isolated orchestration boundary: first verify every signed evidence layer,
 * then call a supplied atomic PostgreSQL consumer. Never authorize execution.
 * The caller remains responsible for ensuring the consumer is trustworthy,
 * atomic and durably persisted; a callback cannot prove those properties.
 */
export function inspectThenConsumeFloorReaderNonce(input,consume){
 const checked=inspectChallengeBoundFloorReader(input);
 if(!checked.challengeMatched)return deny('CHALLENGE_'+checked.reason);
 if(typeof consume!=='function')return deny('NO_ATOMIC_CONSUMER');
 try{
  const c=input.challengeAttestation.claim;
  const readback=input.signedFloorReader.checkpointBinding.floorReadback;
  const request=Object.freeze({
   nonceSha256:checked.requestNonceSha256,
   registryKey:c.registryKey,
   checkpointSequence:checked.checkpointSequence,
   floorRevision:checked.floorRevision,
   rosterSha256:readback.rosterSha256,
   readerFingerprint:input.signedFloorReader.expectedReaderFingerprint,
   challengeDigest:createHash('sha256').update(CLAIM_DOMAIN)
    .update(JSON.stringify(c)).digest('hex')
  });
  const result=consume(request);
  // A Promise is forbidden: the caller must finish an atomic operation
  // before evidence consumption can be reported.
  if(result!=='CONSUMED_EVIDENCE_ONLY')return deny(
   result==='DENY_NONCE_REPLAY'?'NONCE_REPLAY':'CONSUMPTION_NOT_CONFIRMED');
  return Object.freeze({schema:VERIFIED_NONCE_CONSUMPTION_SCHEMA,
   consumed:true,nonceSha256:request.nonceSha256,nonceRecorded:true,
   unresolvedGates:Object.freeze(['INDEPENDENT_DURABLE_NONCE_STORAGE',
    'DATABASE_WRITER_LEAST_PRIVILEGE','AUTHENTICATED_SESSION_TO_SIGNER_BINDING',
    'EXTERNALLY_TRUSTED_WITNESS_AND_REVOCATION']),
   authorization:'DENY',trust:'NOT_ESTABLISHED',
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('CONSUMPTION_FAILURE');}
}
