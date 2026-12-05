'use strict';
// v7.73 — independent Ed25519 checkpoint of exact original v7.66 signed attestation history.
// Verification-only; GO-13 DRAFT/HOLD/DENY. No merge, publication or authority.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-attestation-witness-checkpoint-attestation-continuity.cjs');
const DOMAIN='PALACO-CITADEL-ATTESTATION-WITNESS-CHECKPOINT-ATTESTATION-CONTINUITY-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','checkpoint_id','signer_id','attestation_history_sha256',
 'attestation_history_sequence','attestation_history_head_sha256',
 'attestation_history_floor_sequence','attestation_history_floor_sha256',
 'witness_history_sequence','witness_history_head_sha256',
 'publication_history_sequence','publication_history_head_sha256',
 'upstream_witness_sequence','upstream_witness_head_sha256',
 'receipt_history_sequence','receipt_history_head_sha256',
 'publication_digest_sha256','attestation_count','observed_at',
 'action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function verifyAttestationContinuityCheckpoint(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing attestation continuity checkpoint inputs');
 const {attestationHistoryBytes,contexts,floor,latestWitnessPin,
  latestPublicationPin,latestUpstreamWitnessPin,latestReceiptPin,
  latestPublicationDigest,now,checkpointBytes,checkpointTrust,
  externalAttestationHistoryPin,spentCheckpointIds=[],spentAttestationIds=[]}=args;
 if(!Buffer.isBuffer(attestationHistoryBytes)||!Buffer.isBuffer(checkpointBytes)||
  checkpointBytes.length<1||checkpointBytes.length>16000||
  !Array.isArray(contexts)||!pin(floor)||!pin(latestWitnessPin)||
  !pin(latestPublicationPin)||!pin(latestUpstreamWitnessPin)||
  !pin(latestReceiptPin)||!pin(externalAttestationHistoryPin)||
  !HEX.test(latestPublicationDigest||'')||!Number.isSafeInteger(now)||now<0||
  !checkpointTrust||!ID.test(checkpointTrust.signerId||'')||
  !ID.test(checkpointTrust.operatorDomain||'')||
  !ID.test(checkpointTrust.archiveOperatorDomain||'')||
  checkpointTrust.operatorDomain===checkpointTrust.archiveOperatorDomain||
  checkpointTrust.status!=='ACTIVE'||!HEX.test(checkpointTrust.spkiSha256||'')||
  !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
  new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
  throw Error('Independent nonzero pins and distinct active checkpoint signer required');
 // Complete original v7.66 history and each v7.65 attestation are reverified.
 const checked=verifyContinuity(attestationHistoryBytes,contexts,floor,
  latestWitnessPin,latestPublicationPin,latestUpstreamWitnessPin,
  latestReceiptPin,latestPublicationDigest,now,spentAttestationIds);
 if(checked.sequence!==externalAttestationHistoryPin.sequence||
  checked.head!==externalAttestationHistoryPin.head)
  throw Error('Attestation continuity split-view against independently pinned latest head');
 const historicKeys=new Set(),historicDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['attesterTrust','attestationTrust','witnessTrust','checkpointTrust',
   'attester','signerTrust','previousRoot','successorRoot','rosterWitness','independentWitness']){
   const t=x[name];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')historicKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')historicDomains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const child of x[name])walk(child);
 };
 for(const c of contexts)walk(c);
 if(historicKeys.has(checkpointTrust.spkiSha256)||
  historicDomains.has(checkpointTrust.operatorDomain))
  throw Error('Independent checkpoint signer overlaps earlier attester or custodian');
 let env;
 try{env=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed attestation continuity checkpoint JSON');}
 if(!checkpointBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical attestation continuity checkpoint envelope');
 const p=env.payload;
 if(p.schema!=='palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity-checkpoint/1'||
  !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
  p.signer_id!==checkpointTrust.signerId||
  p.attestation_history_sha256!==sha(attestationHistoryBytes)||
  p.attestation_history_sequence!==checked.sequence||
  p.attestation_history_head_sha256!==checked.head||
  p.attestation_history_floor_sequence!==floor.sequence||
  p.attestation_history_floor_sha256!==floor.head||
  p.witness_history_sequence!==checked.witness_history_sequence||
  p.witness_history_head_sha256!==checked.witness_history_head_sha256||
  p.publication_history_sequence!==checked.publication_history_sequence||
  p.publication_history_head_sha256!==checked.publication_history_head_sha256||
  p.upstream_witness_sequence!==latestUpstreamWitnessPin.sequence||
  p.upstream_witness_head_sha256!==latestUpstreamWitnessPin.head||
  p.receipt_history_sequence!==latestReceiptPin.sequence||
  p.receipt_history_head_sha256!==latestReceiptPin.head||
  p.publication_digest_sha256!==latestPublicationDigest||
  p.attestation_count!==checked.attestation_count||
  p.action!=='ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTATION_HISTORY_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Signed attestation checkpoint binding, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(p.observed_at)||
  !Number.isFinite(Date.parse(p.observed_at))||
  new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
  Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
  throw Error('Stale, future or noncanonical signed attestation checkpoint timestamp');
 let key;
 try{
  key=crypto.createPublicKey(checkpointTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==checkpointTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted attestation continuity checkpoint key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid attestation continuity checkpoint signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid attestation continuity checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity-checkpoint-verification/1',
  result:'PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTATION_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_id:p.checkpoint_id,attestation_history_sha256:sha(attestationHistoryBytes),
  attestation_history_sequence:checked.sequence,
  attestation_history_head_sha256:checked.head,
  attestation_count:checked.attestation_count,
  witness_history_sequence:checked.witness_history_sequence,
  witness_history_head_sha256:checked.witness_history_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided trust and external pins do not prove off-site custody, secure time or current revocation'
 });
}
module.exports={verifyAttestationContinuityCheckpoint,DOMAIN};
