'use strict';
// v7.65 — independently signed witness of exact v7.64 publication witness checkpoint.
// Every upstream signed proof is reverified; no authorization, publication or transfer.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitnessContinuityCheckpoint}=require('./github-publication-checkpoint-witness-continuity-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-PUBLICATION-WITNESS-CONTINUITY-CHECKPOINT-ATTESTATION-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','attestation_id','attester_id','checkpoint_id',
 'checkpoint_sha256','witness_history_sha256','witness_history_sequence',
 'witness_history_head_sha256','witness_history_floor_sequence',
 'witness_history_floor_sha256','publication_history_sequence',
 'publication_history_head_sha256','upstream_witness_sequence',
 'upstream_witness_head_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','publication_digest_sha256','observation_count',
 'observed_at','action','decision','publication','release_approved',
 'remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function timestamp(x){
 if(typeof x!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)||
  !Number.isFinite(Date.parse(x))||
  new Date(x).toISOString().replace('.000Z','Z')!==x)
  throw Error('Noncanonical attestation timestamp');
 return Date.parse(x);
}
function verifyCheckpointAttestation(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing publication witness checkpoint attestation inputs');
 const {checkpointBytes,checkpointTrust,contexts,now,attestationBytes,attesterTrust,
  externalCheckpointSha256,spentAttestationIds=[]}=args;
 if(!Buffer.isBuffer(checkpointBytes)||!Buffer.isBuffer(attestationBytes)||
  attestationBytes.length<1||attestationBytes.length>16000||
  !Array.isArray(contexts)||!HEX.test(externalCheckpointSha256||'')||
  sha(checkpointBytes)!==externalCheckpointSha256||
  !attesterTrust||!ID.test(attesterTrust.attesterId||'')||
  !ID.test(attesterTrust.operatorDomain||'')||
  !ID.test(attesterTrust.archiveOperatorDomain||'')||
  attesterTrust.operatorDomain===attesterTrust.archiveOperatorDomain||
  attesterTrust.status!=='ACTIVE'||!HEX.test(attesterTrust.spkiSha256||'')||
  !Array.isArray(spentAttestationIds)||spentAttestationIds.some(x=>!HEX.test(x))||
  new Set(spentAttestationIds).size!==spentAttestationIds.length)
  throw Error('Missing independent exact checkpoint SHA-256 pin or active attester trust');
 // Recheck v7.64, v7.63, all original Ed25519 witnesses and receipt-history lineage.
 const checked=verifyWitnessContinuityCheckpoint({
  witnessHistoryBytes:args.witnessHistoryBytes,contexts,floor:args.floor,
  latestPublicationPin:args.latestPublicationPin,latestWitnessPin:args.latestWitnessPin,
  latestReceiptPin:args.latestReceiptPin,
  latestPublicationDigest:args.latestPublicationDigest,now,
  checkpointBytes,checkpointTrust,
  externalWitnessHistoryPin:args.externalWitnessHistoryPin,
  spentCheckpointIds:args.spentCheckpointIds||[],
  spentObservationIds:args.spentObservationIds||[]
 });
 if(!checkpointTrust||attesterTrust.spkiSha256===checkpointTrust.spkiSha256||
  attesterTrust.operatorDomain===checkpointTrust.operatorDomain)
  throw Error('Independent attester overlaps checkpoint signer');
 const historicalKeys=new Set(),historicalDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['witnessTrust','attesterTrust','attestationTrust','checkpointTrust',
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
 if(historicalKeys.has(attesterTrust.spkiSha256)||
  historicalDomains.has(attesterTrust.operatorDomain))
  throw Error('Independent attester overlaps historical custodian or witness');
 let env;
 try{env=JSON.parse(attestationBytes.toString('utf8'));}
 catch{throw Error('Malformed publication witness attestation JSON');}
 if(!attestationBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical publication witness checkpoint attestation');
 const p=env.payload,cp=JSON.parse(checkpointBytes.toString('utf8')).payload;
 if(p.schema!=='palaco.citadel.atelier.publication-witness-checkpoint-attestation/1'||
  !HEX.test(p.attestation_id||'')||spentAttestationIds.includes(p.attestation_id)||
  p.attester_id!==attesterTrust.attesterId||
  p.checkpoint_id!==checked.checkpoint_id||
  p.checkpoint_sha256!==externalCheckpointSha256||
  p.witness_history_sha256!==checked.witness_history_sha256||
  p.witness_history_sequence!==checked.witness_history_sequence||
  p.witness_history_head_sha256!==checked.witness_history_head_sha256||
  p.witness_history_floor_sequence!==args.floor.sequence||
  p.witness_history_floor_sha256!==args.floor.head||
  p.publication_history_sequence!==checked.publication_history_sequence||
  p.publication_history_head_sha256!==checked.publication_history_head_sha256||
  p.upstream_witness_sequence!==cp.upstream_witness_sequence||
  p.upstream_witness_head_sha256!==cp.upstream_witness_head_sha256||
  p.receipt_history_sequence!==cp.receipt_history_sequence||
  p.receipt_history_head_sha256!==cp.receipt_history_head_sha256||
  p.publication_digest_sha256!==args.latestPublicationDigest||
  p.observation_count!==checked.observation_count||
  p.action!=='ACKNOWLEDGE_PINNED_PUBLICATION_WITNESS_CHECKPOINT_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Publication witness attestation split-view, replay or forged GO');
 const observed=timestamp(p.observed_at),checkpointTime=timestamp(cp.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed<checkpointTime||
  observed>now||now-observed>86400000)
  throw Error('Stale, future or pre-checkpoint attestation');
 let key;
 try{
  key=crypto.createPublicKey(attesterTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==attesterTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted publication attester key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid publication attestation signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid independent publication attestation Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.publication-witness-checkpoint-attestation-verification/1',
  result:'PINNED_PUBLICATION_WITNESS_CHECKPOINT_ATTESTED_FOR_REVIEW_ONLY',
  attestation_id:p.attestation_id,attester_id:p.attester_id,
  checkpoint_sha256:externalCheckpointSha256,
  witness_history_sha256:checked.witness_history_sha256,
  witness_history_sequence:checked.witness_history_sequence,
  witness_history_head_sha256:checked.witness_history_head_sha256,
  observation_count:checked.observation_count,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Distinct signed attesters and external pins do not prove off-site custody, secure time or current revocation'
 });
}
module.exports={verifyCheckpointAttestation,DOMAIN};
