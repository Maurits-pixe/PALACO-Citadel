#!/usr/bin/env node
// Disposable CI-only child-process HMAC issuer. The issuer rechecks both P-256 signatures.
import {createHmac,randomBytes} from 'node:crypto';
import {inspectThenRecordGovernancePinnedCapsule} from './registry-pin-signed-issuer-trust-checkpoint.mjs';

const DOMAIN='PALACO-CITADEL-ISOLATED-GOVERNANCE-ISSUER-CI-V1|';
const MAX_BYTES=256*1024;
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[a-z0-9-]{3,80}$/;
const deny=reason=>({state:'DENY',reason,authorization:'DENY',trust:'NOT_ESTABLISHED'});
function exact(o,fields){
 if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype)
  return null;
 const keys=Reflect.ownKeys(o);
 if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))
  return null;
 const out={};
 for(const k of fields){
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))return null;
  out[k]=d.value;
 }
 return out;
}
function reply(value){process.stdout.write(JSON.stringify(value)+'\n');}
async function run(){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1'||
    process.env.CITADEL_ISOLATED_GOVERNANCE_ISSUER_CI_ONLY!=='1')
  return reply(deny('CI_ONLY'));
 // This separate configuration channel is controlled by the test harness.
 // It is NOT a remotely authenticated governance trust root.
 const cfg={
  issuerId:process.env.CITADEL_GOV_ISSUER_ID,
  governanceFingerprint:process.env.CITADEL_GOVERNANCE_PIN,
  predecessorSha256:process.env.CITADEL_GOV_PREDECESSOR,
  checkpointSequence:Number(process.env.CITADEL_GOV_MINIMUM_SEQUENCE),
  keyVersion:Number(process.env.CITADEL_GOV_MINIMUM_KEY_VERSION)
 };
 if(!ID.test(cfg.issuerId||'')||!HEX.test(cfg.governanceFingerprint||'')||
    !HEX.test(cfg.predecessorSha256||'')||
    !Number.isSafeInteger(cfg.checkpointSequence)||cfg.checkpointSequence<2||
    !Number.isSafeInteger(cfg.keyVersion)||cfg.keyVersion<1)
  return reply(deny('INVALID_TRUST_CONFIGURATION'));
 let raw='';
 for await(const chunk of process.stdin){
  raw+=chunk;
  if(Buffer.byteLength(raw)>MAX_BYTES)return reply(deny('REQUEST_TOO_LARGE'));
 }
 let request;
 try{request=JSON.parse(raw);}catch{return reply(deny('INVALID_JSON'));}
 const parsed=exact(request,['schema','evidence']);
 if(!parsed||parsed.schema!=='palaco-citadel-isolated-governance-issuer-request-ci-v1')
  return reply(deny('INVALID_PROTOCOL'));
 const evidence=exact(parsed.evidence,['envelope','expectedCasRequest','checkpoint',
  'expectedIssuerId','expectedGovernanceFingerprint','minimumCheckpointSequence',
  'minimumKeyVersion','expectedPreviousCheckpointSha256']);
 if(!evidence)return reply(deny('INVALID_EVIDENCE_SHAPE'));
 // Never permit request-side override of the separately configured trust pin/floor.
 if(evidence.expectedIssuerId!==cfg.issuerId||
    evidence.expectedGovernanceFingerprint!==cfg.governanceFingerprint||
    evidence.expectedPreviousCheckpointSha256!==cfg.predecessorSha256||
    evidence.minimumCheckpointSequence!==cfg.checkpointSequence||
    evidence.minimumKeyVersion!==cfg.keyVersion)
  return reply(deny('TRUST_CONFIGURATION_CONFLICT'));
 const secret=randomBytes(32);
 let callbacks=0;
 const verified=inspectThenRecordGovernancePinnedCapsule(parsed.evidence,receipt=>{
  callbacks++;
  if(!Object.isFrozen(receipt))return 'DENY_UNFROZEN_RECEIPT';
  // This is a throwaway in-process gate, not durable replay recording.
  return callbacks===1?'RECORDED_EVIDENCE_ONLY':'DENY_REPLAY';
 });
 if(!verified.verified||callbacks!==1)
  return reply(deny(verified.reason||'REVERIFICATION_FAILED'));
 const checkpoint=exact(evidence.checkpoint,['claim','governancePublicJwk','signatureBase64Url']);
 const claim=checkpoint&&exact(checkpoint.claim,['schema','issuerId','issuerFingerprint',
  'keyVersion','revoked','checkpointSequence','previousCheckpointSha256']);
 if(!claim||claim.revoked!==false||
    claim.checkpointSequence!==cfg.checkpointSequence||
    claim.keyVersion!==cfg.keyVersion)
  return reply(deny('CHECKPOINT_TRANSITION_CONFLICT'));
 const fields=Object.freeze({
  issuerId:cfg.issuerId,
  governanceFingerprint:cfg.governanceFingerprint,
  previousCheckpointSequence:cfg.checkpointSequence-1,
  previousCheckpointSha256:cfg.predecessorSha256,
  checkpointSequence:cfg.checkpointSequence,
  checkpointSha256:verified.checkpointSha256,
  issuerFingerprint:claim.issuerFingerprint,
  keyVersion:cfg.keyVersion,
  revoked:false,
  capsuleSha256:verified.capsuleSha256
 });
 const payload=DOMAIN+JSON.stringify(fields);
 const proofMacSha256=createHmac('sha256',secret).update(payload).digest('hex');
 reply({state:'ISSUED_EVIDENCE_ONLY',fields,proofMacSha256,
  authorization:'DENY',trust:'NOT_ESTABLISHED'});
}
run().catch(()=>reply(deny('ISSUER_PROCESS_FAILURE')));
