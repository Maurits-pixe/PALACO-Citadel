'use strict';
// v7.38 — separate Ed25519 checkpoint of the exact signed v7.37 history.
// Read-only review. All v7.36 witnesses, v7.35 ledger transitions and rosters
// are verified again before checking this independently pinned signature.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-attester-transition-witness-continuity.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-ATTESTER-TRANSITION-WITNESS-CONTINUITY-CHECKPOINT-V1\n';
const FIELDS=['schema','checkpoint_id','witness_id','continuity_sha256',
 'continuity_sequence','continuity_head_sha256','continuity_floor_sequence',
 'continuity_floor_sha256','ledger_sequence','ledger_head_sha256',
 'latest_candidate_root_spki_sha256','observation_count','observed_at',
 'action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,f)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...f].sort());
function instant(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical attester continuity checkpoint time');
 return Date.parse(s);
}
function verifyCheckpoint(continuityBytes,contexts,continuityFloor,latestLedgerPin,
 now,checkpointBytes,checkpointTrust,spentCheckpointIds=[],spentObservationIds=[]){
 const checked=verifyContinuity(continuityBytes,contexts,continuityFloor,
  latestLedgerPin,now,spentObservationIds);
 if(!Buffer.isBuffer(checkpointBytes)||checkpointBytes.length<1||
 checkpointBytes.length>16000||
 !checkpointTrust||!ID.test(checkpointTrust.witnessId||'')||
 !ID.test(checkpointTrust.operatorDomain||'')||
 !ID.test(checkpointTrust.archiveOperatorDomain||'')||
 checkpointTrust.operatorDomain===checkpointTrust.archiveOperatorDomain||
 !HEX.test(checkpointTrust.spkiSha256||'')||
 checkpointTrust.status!=='ACTIVE'||
 !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
 new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
 throw Error('Missing externally pinned active checkpoint witness and replay record');
 // A second witness must use a separate key and declared operator from EVERY
 // original transition signer, roster signer and v7.36 ledger witness.
 const historicalKeys=new Set(),historicalDomains=new Set();
 for(const ctx of contexts){
  if(!ctx?.witnessTrust||!Array.isArray(ctx.transitionContexts))
   throw Error('Missing historical transition witness proof contexts');
  const signers=[ctx.witnessTrust];
  for(const tr of ctx.transitionContexts){
   if(!tr?.previousRoot||!tr?.successorRoot||!tr?.rosterWitness||
    !tr?.independentWitness)
    throw Error('Missing historic attester root-transition signer');
   signers.push(tr.previousRoot,tr.successorRoot,tr.rosterWitness,tr.independentWitness);
   if(checkpointTrust.archiveOperatorDomain!==tr.previousRoot.archiveOperatorDomain)
    throw Error('Archive operator binding differs from original transition');
  }
  for(const signer of signers){
   if(!HEX.test(signer.spkiSha256||'')||!ID.test(signer.operatorDomain||''))
    throw Error('Invalid historical transition signer pin');
   historicalKeys.add(signer.spkiSha256);
   historicalDomains.add(signer.operatorDomain);
  }
 }
 if(historicalKeys.has(checkpointTrust.spkiSha256)||
 historicalDomains.has(checkpointTrust.operatorDomain))
 throw Error('Checkpoint witness overlaps an earlier signer or operator');
 let envelope;try{envelope=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed transition continuity checkpoint JSON');}
 if(!checkpointBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
 throw Error('Noncanonical transition continuity checkpoint');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.attester-transition-witness-continuity-checkpoint/1'||
 p.action!=='ACKNOWLEDGE_PINNED_ATTESTER_TRANSITION_WITNESS_CONTINUITY_FOR_REVIEW_ONLY'||
 p.witness_id!==checkpointTrust.witnessId||
 !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
 p.continuity_sha256!==sha(continuityBytes)||
 p.continuity_sequence!==checked.sequence||
 p.continuity_head_sha256!==checked.head||
 p.continuity_floor_sequence!==continuityFloor.sequence||
 p.continuity_floor_sha256!==continuityFloor.head||
 p.ledger_sequence!==checked.ledger_sequence||
 p.ledger_head_sha256!==checked.ledger_head_sha256||
 p.latest_candidate_root_spki_sha256!==checked.latest_candidate_root_spki_sha256||
 p.observation_count!==checked.observation_count||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Transition continuity checkpoint split-view, replay or forged GO');
 const seen=instant(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||seen>now||now-seen>86400000)
 throw Error('Stale or future transition continuity checkpoint');
 let key;try{
  key=crypto.createPublicKey(checkpointTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==checkpointTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted transition continuity checkpoint key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid checkpoint signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
 throw Error('Invalid transition continuity checkpoint Ed25519 signature');
 return {schema:'palaco.citadel.atelier.attester-transition-continuity-checkpoint-verification/1',
  result:'PINNED_ATTESTER_TRANSITION_CONTINUITY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_id:p.checkpoint_id,witness_id:p.witness_id,
  continuity_sha256:sha(continuityBytes),
  continuity_sequence:checked.sequence,continuity_head_sha256:checked.head,
  continuity_floor_sequence:continuityFloor.sequence,
  continuity_floor_sha256:continuityFloor.head,
  ledger_sequence:checked.ledger_sequence,ledger_head_sha256:checked.ledger_head_sha256,
  latest_candidate_root_spki_sha256:checked.latest_candidate_root_spki_sha256,
  observation_count:checked.observation_count,
  successor_root_activated:false,transition_authorized:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Signed exact history checked against externally supplied pins; independent signer administration, secure external custody and actual authorization are not established'};
}
module.exports={verifyCheckpoint,DOMAIN};
