'use strict';
// v7.74 — independent Ed25519 witness over exact v7.73 attestation-history checkpoint.
// Read-only rechecks every original signature and external exact pin. GO-13 HOLD/DENY.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyAttestationContinuityCheckpoint}=require('./github-attestation-witness-checkpoint-attestation-continuity-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-ATTESTATION-WITNESS-ATTESTATION-CONTINUITY-CHECKPOINT-WITNESS-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','observation_id','witness_id','checkpoint_id',
 'checkpoint_sha256','attestation_history_sha256','attestation_history_sequence',
 'attestation_history_head_sha256','attestation_history_floor_sequence',
 'attestation_history_floor_sha256','witness_history_sequence',
 'witness_history_head_sha256','publication_history_sequence',
 'publication_history_head_sha256','upstream_witness_sequence',
 'upstream_witness_head_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','publication_digest_sha256',
 'attestation_count','observed_at','action','decision','publication',
 'release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function timestamp(x){
 if(typeof x!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)||
  !Number.isFinite(Date.parse(x))||
  new Date(x).toISOString().replace('.000Z','Z')!==x)
  throw Error('Noncanonical witness timestamp');
 return Date.parse(x);
}
function verifyAttestationContinuityCheckpointWitness(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing attestation continuity witness inputs');
 const {checkpointBytes,checkpointTrust,contexts,now,witnessBytes,witnessTrust,
  externalCheckpointSha256,spentObservationIds=[]}=args;
 if(!Buffer.isBuffer(checkpointBytes)||!Buffer.isBuffer(witnessBytes)||
  witnessBytes.length<1||witnessBytes.length>16000||
  !Array.isArray(contexts)||!HEX.test(externalCheckpointSha256||'')||
  sha(checkpointBytes)!==externalCheckpointSha256||
  !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
  !ID.test(witnessTrust.operatorDomain||'')||
  !ID.test(witnessTrust.archiveOperatorDomain||'')||
  witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
  witnessTrust.status!=='ACTIVE'||!HEX.test(witnessTrust.spkiSha256||'')||
  !Array.isArray(spentObservationIds)||spentObservationIds.some(x=>!HEX.test(x))||
  new Set(spentObservationIds).size!==spentObservationIds.length)
  throw Error('Missing independently pinned exact checkpoint SHA-256 or active witness');
 const checked=verifyAttestationContinuityCheckpoint({
  attestationHistoryBytes:args.attestationHistoryBytes,contexts,floor:args.floor,
  latestWitnessPin:args.latestWitnessPin,
  latestPublicationPin:args.latestPublicationPin,
  latestUpstreamWitnessPin:args.latestUpstreamWitnessPin,
  latestReceiptPin:args.latestReceiptPin,
  latestPublicationDigest:args.latestPublicationDigest,now,
  checkpointBytes,checkpointTrust,
  externalAttestationHistoryPin:args.externalAttestationHistoryPin,
  spentCheckpointIds:args.spentCheckpointIds||[],
  spentAttestationIds:args.spentAttestationIds||[]
 });
 if(!checkpointTrust||witnessTrust.spkiSha256===checkpointTrust.spkiSha256||
  witnessTrust.operatorDomain===checkpointTrust.operatorDomain)
  throw Error('Independent witness overlaps original checkpoint signer');
 const historicalKeys=new Set(),historicalDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['attesterTrust','attestationTrust','witnessTrust',
   'checkpointTrust','signerTrust','previousRoot','successorRoot',
   'rosterWitness','independentWitness']){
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
 if(historicalKeys.has(witnessTrust.spkiSha256)||
  historicalDomains.has(witnessTrust.operatorDomain))
  throw Error('Independent witness overlaps earlier attester or custodian');
 let env;
 try{env=JSON.parse(witnessBytes.toString('utf8'));}
 catch{throw Error('Malformed attestation continuity witness JSON');}
 if(!witnessBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical attestation continuity witness envelope');
 const p=env.payload,cp=JSON.parse(checkpointBytes.toString('utf8')).payload;
 if(p.schema!=='palaco.citadel.atelier.attestation-witness-attestation-continuity-checkpoint-witness/1'||
  !HEX.test(p.observation_id||'')||spentObservationIds.includes(p.observation_id)||
  p.witness_id!==witnessTrust.witnessId||
  p.checkpoint_id!==checked.checkpoint_id||
  p.checkpoint_sha256!==externalCheckpointSha256||
  p.attestation_history_sha256!==checked.attestation_history_sha256||
  p.attestation_history_sequence!==checked.attestation_history_sequence||
  p.attestation_history_head_sha256!==checked.attestation_history_head_sha256||
  p.attestation_history_floor_sequence!==args.floor.sequence||
  p.attestation_history_floor_sha256!==args.floor.head||
  p.witness_history_sequence!==checked.witness_history_sequence||
  p.witness_history_head_sha256!==checked.witness_history_head_sha256||
  p.publication_history_sequence!==cp.publication_history_sequence||
  p.publication_history_head_sha256!==cp.publication_history_head_sha256||
  p.upstream_witness_sequence!==cp.upstream_witness_sequence||
  p.upstream_witness_head_sha256!==cp.upstream_witness_head_sha256||
  p.receipt_history_sequence!==cp.receipt_history_sequence||
  p.receipt_history_head_sha256!==cp.receipt_history_head_sha256||
  p.publication_digest_sha256!==args.latestPublicationDigest||
  p.attestation_count!==checked.attestation_count||
  p.action!=='ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Attestation continuity witness split-view, replay or forged GO');
 const observed=timestamp(p.observed_at),checkpointTime=timestamp(cp.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed<checkpointTime||
  observed>now||now-observed>86400000)
  throw Error('Stale, future or pre-checkpoint witness');
 let key;
 try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted independent attestation continuity witness key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid witness Ed25519 signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid independent attestation continuity witness Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.attestation-witness-attestation-continuity-checkpoint-witness-verification/1',
  result:'PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  checkpoint_sha256:externalCheckpointSha256,
  attestation_history_sha256:checked.attestation_history_sha256,
  attestation_history_sequence:checked.attestation_history_sequence,
  attestation_history_head_sha256:checked.attestation_history_head_sha256,
  attestation_count:checked.attestation_count,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided signer trust and external pins do not prove actual off-site custody, secure time or current revocation'
 });
}
module.exports={verifyAttestationContinuityCheckpointWitness,DOMAIN};
