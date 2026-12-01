'use strict';
// v7.40 — independent read-only Ed25519 witness of v7.39 checkpoint succession.
// Every original checkpoint and the full signed root-transition provenance is
// verified again. No trust anchor updates, transfer or root activation.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifySuccession}=require('./github-transition-continuity-checkpoint-succession.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-TRANSITION-CHECKPOINT-SUCCESSION-WITNESS-V1\n';
const FIELDS=['schema','witness_id','observation_id','succession_sha256',
 'succession_sequence','succession_head_sha256','succession_floor_sequence',
 'succession_floor_sha256','continuity_sequence','continuity_head_sha256',
 'ledger_sequence','ledger_head_sha256','latest_candidate_root_spki_sha256',
 'checkpoint_count','observed_at','action','decision','publication',
 'release_approved','remote_custody_proven'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function timestamp(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical checkpoint succession witness timestamp');
 return Date.parse(s);
}
function verifyWitness(successionBytes,contexts,successionFloor,latestContinuityPin,
 latestLedgerPin,now,observationBytes,witnessTrust,spentObservations=[],
 spentCheckpointIds=[]){
 const verified=verifySuccession(successionBytes,contexts,successionFloor,
  latestContinuityPin,latestLedgerPin,now,spentCheckpointIds);
 if(!Buffer.isBuffer(observationBytes)||observationBytes.length<1||
 observationBytes.length>16000||
 !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
 !ID.test(witnessTrust.operatorDomain||'')||
 !ID.test(witnessTrust.archiveOperatorDomain||'')||
 witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
 !HEX.test(witnessTrust.spkiSha256||'')||
 witnessTrust.status!=='ACTIVE'||
 !Array.isArray(spentObservations)||
 spentObservations.some(x=>!HEX.test(x))||
 new Set(spentObservations).size!==spentObservations.length)
 throw Error('Missing externally pinned active succession witness or replay register');
 const historicKeys=new Set(),historicDomains=new Set();
 for(const ctx of contexts){
  if(!ctx?.checkpointTrust||!Array.isArray(ctx.continuityContexts))
   throw Error('Missing historical checkpoint trust contexts');
  const signers=[ctx.checkpointTrust];
  for(const entry of ctx.continuityContexts){
   if(!entry?.witnessTrust||!Array.isArray(entry.transitionContexts))
    throw Error('Missing underlying signed transition evidence contexts');
   signers.push(entry.witnessTrust);
   for(const tr of entry.transitionContexts){
    if(!tr?.previousRoot||!tr?.successorRoot||
     !tr?.rosterWitness||!tr?.independentWitness)
     throw Error('Missing signed root-transition roles');
    if(witnessTrust.archiveOperatorDomain!==tr.previousRoot.archiveOperatorDomain)
     throw Error('Archive owner differs from original trust chain');
    signers.push(tr.previousRoot,tr.successorRoot,tr.rosterWitness,tr.independentWitness);
   }
  }
  for(const signer of signers){
   if(!HEX.test(signer.spkiSha256||'')||!ID.test(signer.operatorDomain||''))
    throw Error('Unpinned historical signer');
   historicKeys.add(signer.spkiSha256);historicDomains.add(signer.operatorDomain);
  }
 }
 if(historicKeys.has(witnessTrust.spkiSha256)||
 historicDomains.has(witnessTrust.operatorDomain))
 throw Error('Checkpoint succession witness overlaps earlier key or operator');
 let envelope;try{envelope=JSON.parse(observationBytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint succession witness JSON');}
 if(!observationBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
 throw Error('Noncanonical checkpoint succession witness envelope');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.transition-checkpoint-succession-witness/1'||
 p.action!=='ACKNOWLEDGE_PINNED_TRANSITION_CHECKPOINT_SUCCESSION_FOR_REVIEW_ONLY'||
 p.witness_id!==witnessTrust.witnessId||
 !HEX.test(p.observation_id||'')||spentObservations.includes(p.observation_id)||
 p.succession_sha256!==sha(successionBytes)||
 p.succession_sequence!==verified.sequence||
 p.succession_head_sha256!==verified.head||
 p.succession_floor_sequence!==successionFloor.sequence||
 p.succession_floor_sha256!==successionFloor.head||
 p.continuity_sequence!==verified.continuity_sequence||
 p.continuity_head_sha256!==verified.continuity_head_sha256||
 p.ledger_sequence!==verified.ledger_sequence||
 p.ledger_head_sha256!==verified.ledger_head_sha256||
 p.latest_candidate_root_spki_sha256!==verified.latest_candidate_root_spki_sha256||
 p.checkpoint_count!==verified.checkpoint_count||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Checkpoint succession witness split-view, replay or forged GO');
 const observed=timestamp(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed>now||now-observed>86400000)
 throw Error('Stale or future checkpoint succession witness observation');
 let key;try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted checkpoint succession witness key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid checkpoint succession signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
 throw Error('Invalid checkpoint succession witness Ed25519 signature');
 return {schema:'palaco.citadel.atelier.transition-checkpoint-succession-witness-verification/1',
  result:'PINNED_TRANSITION_CHECKPOINT_SUCCESSION_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  succession_sha256:sha(successionBytes),
  succession_sequence:verified.sequence,succession_head_sha256:verified.head,
  succession_floor_sequence:successionFloor.sequence,
  succession_floor_sha256:successionFloor.head,
  continuity_sequence:verified.continuity_sequence,
  continuity_head_sha256:verified.continuity_head_sha256,
  ledger_sequence:verified.ledger_sequence,ledger_head_sha256:verified.ledger_head_sha256,
  latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
  checkpoint_count:verified.checkpoint_count,
  successor_root_activated:false,transition_authorized:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline signed review against external exact pins; operational independence, current revocations, custody and release remain unproven'};
}
module.exports={verifyWitness,DOMAIN};
