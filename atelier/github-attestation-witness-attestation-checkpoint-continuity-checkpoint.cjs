'use strict';
// v7.76: independently signed checkpoint of exact v7.75 witness-continuity bytes.
// Read-only, fail-closed, DRAFT/HOLD/DENY. No remote custody or release authority.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-attestation-witness-attestation-checkpoint-continuity.cjs');
const DOMAIN='PALACO-CITADEL-ATTESTATION-WITNESS-ATTESTATION-CHECKPOINT-CONTINUITY-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','checkpoint_id','signer_id','witness_history_sha256',
 'witness_history_sequence','witness_history_head_sha256',
 'witness_history_floor_sequence','witness_history_floor_sha256',
 'attestation_history_sequence','attestation_history_head_sha256',
 'upstream_witness_sequence','upstream_witness_head_sha256',
 'publication_history_sequence','publication_history_head_sha256',
 'receipt_history_sequence','receipt_history_head_sha256',
 'publication_digest_sha256','observation_count','observed_at',
 'action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function verifyWitnessContinuityCheckpoint(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing attestation witness history checkpoint arguments');
 const {witnessHistoryBytes,contexts,floor,latestAttestationPin,latestWitnessPin,
 latestPublicationPin,latestUpstreamWitnessPin,latestReceiptPin,
 latestPublicationDigest,now,checkpointBytes,checkpointTrust,
 externalWitnessHistoryPin,spentCheckpointIds=[],spentObservationIds=[]}=args;
 if(!Buffer.isBuffer(witnessHistoryBytes)||!Buffer.isBuffer(checkpointBytes)||
  checkpointBytes.length<1||checkpointBytes.length>16000||
  !Array.isArray(contexts)||!pin(floor)||!pin(latestAttestationPin)||
  !pin(latestWitnessPin)||!pin(latestPublicationPin)||
  !pin(latestUpstreamWitnessPin)||!pin(latestReceiptPin)||
  !pin(externalWitnessHistoryPin)||!HEX.test(latestPublicationDigest||'')||
  !Number.isSafeInteger(now)||now<0||
  !checkpointTrust||!ID.test(checkpointTrust.signerId||'')||
  !ID.test(checkpointTrust.operatorDomain||'')||
  !ID.test(checkpointTrust.archiveOperatorDomain||'')||
  checkpointTrust.operatorDomain===checkpointTrust.archiveOperatorDomain||
  checkpointTrust.status!=='ACTIVE'||!HEX.test(checkpointTrust.spkiSha256||'')||
  !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
  new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
  throw Error('Independent active signer, nonzero external pins and replay state required');
 const checked=verifyContinuity(witnessHistoryBytes,contexts,floor,
  latestAttestationPin,latestWitnessPin,latestPublicationPin,
  latestUpstreamWitnessPin,latestReceiptPin,latestPublicationDigest,now,
  spentObservationIds);
 if(checked.sequence!==externalWitnessHistoryPin.sequence||
  checked.head!==externalWitnessHistoryPin.head)
  throw Error('Attestation witness history split-view against independent latest pin');
 const historicalKeys=new Set(),historicalDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['attesterTrust','attestationTrust','witnessTrust','checkpointTrust',
   'signerTrust','previousRoot','successorRoot','rosterWitness','independentWitness']){
   const t=x[name];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')historicalKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')historicalDomains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const c of x[name])walk(c);
 };
 for(const c of contexts)walk(c);
 if(historicalKeys.has(checkpointTrust.spkiSha256)||
  historicalDomains.has(checkpointTrust.operatorDomain))
  throw Error('Independent checkpoint signer overlaps earlier witness or custodian');
 let env;
 try{env=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed attestation witness checkpoint JSON');}
 if(!checkpointBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical attestation witness checkpoint envelope');
 const p=env.payload;
 if(p.schema!=='palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity-checkpoint/1'||
  !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
  p.signer_id!==checkpointTrust.signerId||
  p.witness_history_sha256!==sha(witnessHistoryBytes)||
  p.witness_history_sequence!==checked.sequence||
  p.witness_history_head_sha256!==checked.head||
  p.witness_history_floor_sequence!==floor.sequence||
  p.witness_history_floor_sha256!==floor.head||
  p.attestation_history_sequence!==checked.attestation_history_sequence||
  p.attestation_history_head_sha256!==checked.attestation_history_head_sha256||
  p.upstream_witness_sequence!==checked.witness_history_sequence||
  p.upstream_witness_head_sha256!==checked.witness_history_head_sha256||
  p.publication_history_sequence!==latestPublicationPin.sequence||
  p.publication_history_head_sha256!==latestPublicationPin.head||
  p.receipt_history_sequence!==latestReceiptPin.sequence||
  p.receipt_history_head_sha256!==latestReceiptPin.head||
  p.publication_digest_sha256!==latestPublicationDigest||
  p.observation_count!==checked.observation_count||
  p.action!=='ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_ATTESTATION_HISTORY_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Attestation witness checkpoint binding, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(p.observed_at)||
  !Number.isFinite(Date.parse(p.observed_at))||
  new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
  Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
  throw Error('Stale, future or noncanonical signed attestation witness checkpoint time');
 let key;
 try{
  key=crypto.createPublicKey(checkpointTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==checkpointTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted attestation witness checkpoint key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid checkpoint signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid attestation witness checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity-checkpoint-verification/1',
  result:'PINNED_ATTESTATION_WITNESS_ATTESTATION_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_id:p.checkpoint_id,witness_history_sha256:sha(witnessHistoryBytes),
  witness_history_sequence:checked.sequence,witness_history_head_sha256:checked.head,
  observation_count:checked.observation_count,
  attestation_history_sequence:checked.attestation_history_sequence,
  attestation_history_head_sha256:checked.attestation_history_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided external pins and trust do not establish actual custody, live revocation or secure time'
 });
}
module.exports={verifyWitnessContinuityCheckpoint,DOMAIN};
