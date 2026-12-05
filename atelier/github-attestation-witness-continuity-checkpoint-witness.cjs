'use strict';
// v7.77: independently signed Ed25519 attestation of the exact signed v7.76 checkpoint.
// Verification only. GO-13 DRAFT/HOLD/DENY. No remote custody, authorization or transfer.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitnessContinuityCheckpoint}=require('./github-attestation-witness-attestation-checkpoint-continuity-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-ATTESTATION-WITNESS-ATTESTATION-CHECKPOINT-CONTINUITY-WITNESS-V1\n';
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','observation_id','witness_id','checkpoint_id',
 'checkpoint_sha256','witness_history_sha256','witness_history_sequence',
 'witness_history_head_sha256','witness_history_floor_sequence',
 'witness_history_floor_sha256','attestation_history_sequence',
 'attestation_history_head_sha256','upstream_witness_sequence',
 'upstream_witness_head_sha256','publication_history_sequence',
 'publication_history_head_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','publication_digest_sha256','observation_count',
 'observed_at','action','decision','publication','release_approved',
 'remote_custody_proven'];
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&
 JSON.stringify(Object.keys(obj).sort())===JSON.stringify([...keys].sort());
function timestamp(value){
 if(typeof value!=='string'||
  !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)||
  !Number.isFinite(Date.parse(value))||
  new Date(value).toISOString().replace('.000Z','Z')!==value)
  throw Error('Noncanonical attestation timestamp');
 return Date.parse(value);
}
function verifyCheckpointWitness(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing attestation witness checkpoint evidence');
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
  !Array.isArray(spentObservationIds)||
  spentObservationIds.some(x=>!HEX.test(x))||
  new Set(spentObservationIds).size!==spentObservationIds.length)
  throw Error('Missing independently pinned exact checkpoint SHA-256 or active witness');
 // Mandatory complete upstream verification, never solely trust a summarized result.
 const checked=verifyWitnessContinuityCheckpoint({
  witnessHistoryBytes:args.witnessHistoryBytes,contexts,floor:args.floor,
  latestAttestationPin:args.latestAttestationPin,
  latestWitnessPin:args.latestWitnessPin,
  latestPublicationPin:args.latestPublicationPin,
  latestUpstreamWitnessPin:args.latestUpstreamWitnessPin,
  latestReceiptPin:args.latestReceiptPin,
  latestPublicationDigest:args.latestPublicationDigest,now,
  checkpointBytes,checkpointTrust,
  externalWitnessHistoryPin:args.externalWitnessHistoryPin,
  spentCheckpointIds:args.spentCheckpointIds||[],
  spentObservationIds:args.spentUpstreamObservationIds||[]
 });
 if(!checkpointTrust||witnessTrust.spkiSha256===checkpointTrust.spkiSha256||
  witnessTrust.operatorDomain===checkpointTrust.operatorDomain)
  throw Error('Independent witness overlaps checkpoint signer');
 const historicalKeys=new Set(),historicalDomains=new Set();
 const walk=obj=>{
  if(!obj||typeof obj!=='object')return;
  for(const name of ['attesterTrust','attestationTrust','witnessTrust','checkpointTrust',
   'signerTrust','previousRoot','successorRoot','rosterWitness','independentWitness']){
   const trust=obj[name];
   if(trust&&typeof trust==='object'){
    if(typeof trust.spkiSha256==='string')historicalKeys.add(trust.spkiSha256);
    if(typeof trust.operatorDomain==='string')historicalDomains.add(trust.operatorDomain);
   }
  }
  if(Array.isArray(obj.trusts))for(const t of obj.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(obj[name]))for(const child of obj[name])walk(child);
 };
 for(const c of contexts)walk(c);
 if(historicalKeys.has(witnessTrust.spkiSha256)||
  historicalDomains.has(witnessTrust.operatorDomain))
  throw Error('Independent witness overlaps historical custodian or witness');
 let env;
 try{env=JSON.parse(witnessBytes.toString('utf8'));}
 catch{throw Error('Malformed independent checkpoint attestation JSON');}
 if(!witnessBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical checkpoint attestation envelope');
 const p=env.payload,cp=JSON.parse(checkpointBytes.toString('utf8')).payload;
 if(p.schema!=='palaco.citadel.atelier.attestation-witness-attestation-continuity-checkpoint-witness/1'||
  !HEX.test(p.observation_id||'')||spentObservationIds.includes(p.observation_id)||
  p.witness_id!==witnessTrust.witnessId||
  p.checkpoint_id!==checked.checkpoint_id||
  p.checkpoint_sha256!==externalCheckpointSha256||
  p.witness_history_sha256!==checked.witness_history_sha256||
  p.witness_history_sequence!==checked.witness_history_sequence||
  p.witness_history_head_sha256!==checked.witness_history_head_sha256||
  p.witness_history_floor_sequence!==args.floor.sequence||
  p.witness_history_floor_sha256!==args.floor.head||
  p.attestation_history_sequence!==checked.attestation_history_sequence||
  p.attestation_history_head_sha256!==checked.attestation_history_head_sha256||
  p.upstream_witness_sequence!==cp.upstream_witness_sequence||
  p.upstream_witness_head_sha256!==cp.upstream_witness_head_sha256||
  p.publication_history_sequence!==cp.publication_history_sequence||
  p.publication_history_head_sha256!==cp.publication_history_head_sha256||
  p.receipt_history_sequence!==cp.receipt_history_sequence||
  p.receipt_history_head_sha256!==cp.receipt_history_head_sha256||
  p.publication_digest_sha256!==args.latestPublicationDigest||
  p.observation_count!==checked.observation_count||
  p.action!=='ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Attestation checkpoint split-view, replay or forged GO');
 const observed=timestamp(p.observed_at),checkpointTime=timestamp(cp.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed<checkpointTime||
  observed>now||now-observed>86400000)
  throw Error('Stale, future or pre-checkpoint attestation');
 let key;
 try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted independent witness key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid attestation signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid independent checkpoint attestation Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.attestation-witness-attestation-continuity-checkpoint-witness-verification/1',
  result:'PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  checkpoint_sha256:externalCheckpointSha256,
  witness_history_sha256:checked.witness_history_sha256,
  witness_history_sequence:checked.witness_history_sequence,
  witness_history_head_sha256:checked.witness_history_head_sha256,
  observation_count:checked.observation_count,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Separate claimed key roles and caller-provided pins do not prove off-site custody, secure time or current revocation'
 });
}
module.exports={verifyCheckpointWitness,DOMAIN};
