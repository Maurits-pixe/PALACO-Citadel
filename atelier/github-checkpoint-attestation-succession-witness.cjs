'use strict';
// v7.44 — independent Ed25519 witness for the exact v7.43 attestation succession.
// Read-only re-verification of all original signed evidence. Never grants GO.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifySuccession}=require('./github-checkpoint-lineage-attestation-succession.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-CHECKPOINT-ATTESTATION-SUCCESSION-WITNESS-V1\n';
const FIELDS=['schema','observation_id','witness_id','attestation_succession_sha256',
 'attestation_succession_sequence','attestation_succession_head_sha256',
 'attestation_succession_floor_sequence','attestation_succession_floor_sha256',
 'lineage_sequence','lineage_head_sha256','checkpoint_succession_sequence',
 'checkpoint_succession_head_sha256','continuity_sequence','continuity_head_sha256',
 'transition_ledger_sequence','transition_ledger_head_sha256',
 'latest_candidate_root_spki_sha256','attestation_count','observed_at',
 'action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function timestamp(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical attestation succession witness time');
 return Date.parse(s);
}
function verifyWitness(successionBytes,contexts,floor,latestLineagePin,
 latestCheckpointPin,latestContinuityPin,latestLedgerPin,now,
 observationBytes,witnessTrust,spentObservations=[],spentAttestations=[]){
 const checked=verifySuccession(successionBytes,contexts,floor,latestLineagePin,
  latestCheckpointPin,latestContinuityPin,latestLedgerPin,now,spentAttestations);
 if(!Buffer.isBuffer(observationBytes)||observationBytes.length<1||
 observationBytes.length>16000||
 !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
 !ID.test(witnessTrust.operatorDomain||'')||
 !ID.test(witnessTrust.archiveOperatorDomain||'')||
 witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
 !HEX.test(witnessTrust.spkiSha256||'')||witnessTrust.status!=='ACTIVE'||
 !Array.isArray(spentObservations)||
 spentObservations.some(x=>!HEX.test(x))||
 new Set(spentObservations).size!==spentObservations.length)
 throw Error('Missing externally pinned active attestation succession witness');
 // Distinct from every role in the full signed provenance, not merely the
 // immediate v7.42 attestor. Role uniqueness is a declared separation;
 // real organizational independence is not established by this verifier.
 const priorKeys=new Set(),priorDomains=new Set();
 const walk=(node)=>{
  if(!node||typeof node!=='object')return;
  for(const name of ['attesterTrust','witnessTrust','checkpointTrust',
   'previousRoot','successorRoot','rosterWitness','independentWitness']){
   const signer=node[name];
   if(signer){
    if(!HEX.test(signer.spkiSha256||'')||!ID.test(signer.operatorDomain||''))
     throw Error('Malformed historic attestation signer pin');
    if(signer.archiveOperatorDomain!==undefined&&
     signer.archiveOperatorDomain!==witnessTrust.archiveOperatorDomain)
     throw Error('Historical archive domain mismatch');
    priorKeys.add(signer.spkiSha256);priorDomains.add(signer.operatorDomain);
   }
  }
  for(const name of ['lineageContexts','successionContexts','continuityContexts',
   'transitionContexts']){
   if(node[name]!==undefined){
    if(!Array.isArray(node[name]))throw Error('Missing historical signer contexts');
    for(const nested of node[name])walk(nested);
   }
  }
 };
 for(const ctx of contexts)walk(ctx);
 if(priorKeys.has(witnessTrust.spkiSha256)||
 priorDomains.has(witnessTrust.operatorDomain))
 throw Error('Attestation succession witness overlaps previous signer or operator');
 let envelope;try{envelope=JSON.parse(observationBytes.toString('utf8'));}
 catch{throw Error('Malformed succession witness JSON');}
 if(!observationBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
 throw Error('Noncanonical attestation succession witness');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.checkpoint-attestation-succession-witness/1'||
 p.action!=='ACKNOWLEDGE_PINNED_CHECKPOINT_ATTESTATION_SUCCESSION_FOR_REVIEW_ONLY'||
 p.witness_id!==witnessTrust.witnessId||
 !HEX.test(p.observation_id||'')||spentObservations.includes(p.observation_id)||
 p.attestation_succession_sha256!==sha(successionBytes)||
 p.attestation_succession_sequence!==checked.sequence||
 p.attestation_succession_head_sha256!==checked.head||
 p.attestation_succession_floor_sequence!==floor.sequence||
 p.attestation_succession_floor_sha256!==floor.head||
 p.lineage_sequence!==checked.lineage_sequence||
 p.lineage_head_sha256!==checked.lineage_head_sha256||
 p.checkpoint_succession_sequence!==checked.succession_sequence||
 p.checkpoint_succession_head_sha256!==checked.succession_head_sha256||
 p.continuity_sequence!==checked.continuity_sequence||
 p.continuity_head_sha256!==checked.continuity_head_sha256||
 p.transition_ledger_sequence!==checked.ledger_sequence||
 p.transition_ledger_head_sha256!==checked.ledger_head_sha256||
 p.latest_candidate_root_spki_sha256!==checked.latest_candidate_root_spki_sha256||
 p.attestation_count!==checked.attestation_count||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Attestation succession witness split-view, replay or forged GO');
 const observed=timestamp(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed>now||now-observed>86400000)
 throw Error('Stale or future attestation succession witness');
 let key;try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted attestation succession witness key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid attestation succession witness signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
 throw Error('Invalid attestation succession witness Ed25519 signature');
 return {schema:'palaco.citadel.atelier.checkpoint-attestation-succession-witness-verification/1',
  result:'PINNED_CHECKPOINT_ATTESTATION_SUCCESSION_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  attestation_succession_sha256:sha(successionBytes),
  attestation_succession_sequence:checked.sequence,
  attestation_succession_head_sha256:checked.head,
  attestation_succession_floor_sequence:floor.sequence,
  attestation_succession_floor_sha256:floor.head,
  lineage_sequence:checked.lineage_sequence,lineage_head_sha256:checked.lineage_head_sha256,
  checkpoint_succession_sequence:checked.succession_sequence,
  checkpoint_succession_head_sha256:checked.succession_head_sha256,
  continuity_sequence:checked.continuity_sequence,
  continuity_head_sha256:checked.continuity_head_sha256,
  transition_ledger_sequence:checked.ledger_sequence,
  transition_ledger_head_sha256:checked.ledger_head_sha256,
  latest_candidate_root_spki_sha256:checked.latest_candidate_root_spki_sha256,
  attestation_count:checked.attestation_count,
  root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline evidence review with caller supplied pins and replay registry; no external independence, secure time, current revocation status, custody or authority proven'};
}
module.exports={verifyWitness,DOMAIN};
