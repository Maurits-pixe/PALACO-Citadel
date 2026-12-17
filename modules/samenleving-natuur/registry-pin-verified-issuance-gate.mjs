import {createHash} from 'node:crypto';
import {inspectChallengeBoundFloorReader} from './registry-pin-floor-reader-challenge.mjs';

export const VERIFIED_ISSUANCE_GATE_SCHEMA='palaco-citadel-verified-issuance-gate-v1';
const DOMAIN=Buffer.from('PALACO-CITADEL-VERIFIED-CHALLENGE-CONSUMPTION-V1\n');
const HEX=/^[0-9a-f]{64}$/;
const deny=reason=>Object.freeze({schema:VERIFIED_ISSUANCE_GATE_SCHEMA,
 evidenceConsumed:false,reason,trust:'NOT_ESTABLISHED',authorization:'DENY',
 stateChanged:false,executionAllowed:false,releaseAllowed:false});
/**
 * Verify signed evidence *before* invoking a separately supplied MAC issuer.
 * The issuer and writer are synchronous injectable adapters in this CI-only
 * prototype; the caller must independently enforce their capabilities.
 */
export function inspectThenIssueAndConsumeChallenge(input,issueProof,consumeProof){
 const verified=inspectChallengeBoundFloorReader(input);
 if(!verified.challengeMatched)return deny('CHALLENGE_'+verified.reason);
 if(typeof issueProof!=='function'||typeof consumeProof!=='function')
  return deny('MISSING_CAPABILITY');
 try{
  const c=input.challengeAttestation.claim;
  const row=input.signedFloorReader.checkpointBinding.floorReadback;
  const request=Object.freeze({
   nonceSha256:verified.requestNonceSha256,registryKey:c.registryKey,
   checkpointSequence:verified.checkpointSequence,
   floorRevision:verified.floorRevision,rosterSha256:row.rosterSha256,
   readerFingerprint:input.signedFloorReader.expectedReaderFingerprint,
   challengeDigest:createHash('sha256').update(DOMAIN)
    .update(JSON.stringify(c)).digest('hex')
  });
  const mac=issueProof(request);
  if(typeof mac!=='string'||!HEX.test(mac))
   return deny('INVALID_ISSUED_PROOF');
  // Writer gets a distinct immutable object; it never receives signing keys.
  const result=consumeProof(Object.freeze({...request,proofMacSha256:mac}));
  if(result!=='CONSUMED_EVIDENCE_ONLY')
   return deny(result==='DENY_NONCE_REPLAY'?'NONCE_REPLAY':'COMMIT_NOT_CONFIRMED');
  return Object.freeze({schema:VERIFIED_ISSUANCE_GATE_SCHEMA,
   evidenceConsumed:true,nonceSha256:request.nonceSha256,
   challengeDigest:request.challengeDigest,
   unresolvedGates:Object.freeze([
    'INDEPENDENT_ISSUER_CUSTODY','AUTHENTICATED_CRYPTO_VERIFIER_TO_ISSUER_CHANNEL',
    'DATABASE_BACKED_DURABLE_COMMIT_ATTESTATION',
    'EXTERNALLY_TRUSTED_WITNESS_AND_REVOCATION']),
   trust:'NOT_ESTABLISHED',authorization:'DENY',stateChanged:false,
   executionAllowed:false,releaseAllowed:false});
 }catch{return deny('ISSUANCE_OR_CONSUMPTION_FAILURE');}
}
