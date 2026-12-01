'use strict';
// v7.42 — separate Ed25519 attestation over the exact v7.41 witness lineage.
// Read-only proof review. No trust anchor or root activation.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLineage}=require('./github-checkpoint-succession-witness-lineage.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-CHECKPOINT-WITNESS-LINEAGE-ATTESTATION-V1\n';
const FIELDS=['schema','attestation_id','attester_id','lineage_sha256',
 'lineage_sequence','lineage_head_sha256','lineage_floor_sequence',
 'lineage_floor_sha256','succession_sequence','succession_head_sha256',
 'continuity_sequence','continuity_head_sha256','ledger_sequence',
 'ledger_head_sha256','latest_candidate_root_spki_sha256','observation_count',
 'observed_at','action','decision','publication','release_approved',
 'remote_custody_proven'];
const exact=(x,f)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...f].sort());
function timestamp(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical lineage attestation time');
 return Date.parse(s);
}
function verifyAttestation(lineageBytes,contexts,lineageFloor,latestSuccessionPin,
 latestContinuityPin,latestLedgerPin,now,attestationBytes,attesterTrust,
 spentAttestations=[],spentWitnesses=[]){
 const checked=verifyLineage(lineageBytes,contexts,lineageFloor,latestSuccessionPin,
  latestContinuityPin,latestLedgerPin,now,spentWitnesses);
 if(!Buffer.isBuffer(attestationBytes)||attestationBytes.length<1||
 attestationBytes.length>16000||
 !attesterTrust||!ID.test(attesterTrust.attesterId||'')||
 !ID.test(attesterTrust.operatorDomain||'')||
 !ID.test(attesterTrust.archiveOperatorDomain||'')||
 attesterTrust.operatorDomain===attesterTrust.archiveOperatorDomain||
 !HEX.test(attesterTrust.spkiSha256||'')||attesterTrust.status!=='ACTIVE'||
 !Array.isArray(spentAttestations)||
 spentAttestations.some(x=>!HEX.test(x))||
 new Set(spentAttestations).size!==spentAttestations.length)
 throw Error('Missing externally pinned active lineage attestor or replay registry');
 const previousKeys=new Set(),previousOperators=new Set();
 for(const ctx of contexts){
  if(!ctx?.witnessTrust||!Array.isArray(ctx.successionContexts))
   throw Error('Missing original signed lineage witness contexts');
  const signers=[ctx.witnessTrust];
  for(const cp of ctx.successionContexts){
   if(!cp?.checkpointTrust||!Array.isArray(cp.continuityContexts))
    throw Error('Missing original signed checkpoint contexts');
   signers.push(cp.checkpointTrust);
   for(const observation of cp.continuityContexts){
    if(!observation?.witnessTrust||!Array.isArray(observation.transitionContexts))
     throw Error('Missing original signed continuity witness contexts');
    signers.push(observation.witnessTrust);
    for(const tr of observation.transitionContexts){
     if(!tr?.previousRoot||!tr?.successorRoot||
      !tr?.rosterWitness||!tr?.independentWitness)
      throw Error('Missing historical transition signer roles');
     if(attesterTrust.archiveOperatorDomain!==tr.previousRoot.archiveOperatorDomain)
      throw Error('Archive owner differs from original trust chain');
     signers.push(tr.previousRoot,tr.successorRoot,tr.rosterWitness,tr.independentWitness);
    }
   }
  }
  for(const signer of signers){
   if(!HEX.test(signer.spkiSha256||'')||!ID.test(signer.operatorDomain||''))
    throw Error('Unpinned historical lineage signer');
   previousKeys.add(signer.spkiSha256);
   previousOperators.add(signer.operatorDomain);
  }
 }
 if(previousKeys.has(attesterTrust.spkiSha256)||
 previousOperators.has(attesterTrust.operatorDomain))
 throw Error('Lineage attestor overlaps historical signer key or operator');
 let envelope;try{envelope=JSON.parse(attestationBytes.toString('utf8'));}
 catch{throw Error('Malformed lineage attestation JSON');}
 if(!attestationBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
 throw Error('Noncanonical lineage attestation');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.checkpoint-witness-lineage-attestation/1'||
 p.action!=='ACKNOWLEDGE_PINNED_CHECKPOINT_WITNESS_LINEAGE_FOR_REVIEW_ONLY'||
 p.attester_id!==attesterTrust.attesterId||
 !HEX.test(p.attestation_id||'')||spentAttestations.includes(p.attestation_id)||
 p.lineage_sha256!==sha(lineageBytes)||
 p.lineage_sequence!==checked.sequence||
 p.lineage_head_sha256!==checked.head||
 p.lineage_floor_sequence!==lineageFloor.sequence||
 p.lineage_floor_sha256!==lineageFloor.head||
 p.succession_sequence!==checked.succession_sequence||
 p.succession_head_sha256!==checked.succession_head_sha256||
 p.continuity_sequence!==checked.continuity_sequence||
 p.continuity_head_sha256!==checked.continuity_head_sha256||
 p.ledger_sequence!==checked.ledger_sequence||
 p.ledger_head_sha256!==checked.ledger_head_sha256||
 p.latest_candidate_root_spki_sha256!==checked.latest_candidate_root_spki_sha256||
 p.observation_count!==checked.observation_count||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Lineage attestation split-view, replay or forged GO');
 const observed=timestamp(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed>now||now-observed>86400000)
 throw Error('Stale or future lineage attestation');
 let key;try{
  key=crypto.createPublicKey(attesterTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==attesterTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted lineage attestation key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid lineage attestation signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
 throw Error('Invalid lineage attestation Ed25519 signature');
 return {schema:'palaco.citadel.atelier.checkpoint-witness-lineage-attestation-verification/1',
  result:'PINNED_CHECKPOINT_WITNESS_LINEAGE_ATTESTED_FOR_REVIEW_ONLY',
  attestation_id:p.attestation_id,attester_id:p.attester_id,
  lineage_sha256:sha(lineageBytes),lineage_sequence:checked.sequence,
  lineage_head_sha256:checked.head,lineage_floor_sequence:lineageFloor.sequence,
  lineage_floor_sha256:lineageFloor.head,
  succession_sequence:checked.succession_sequence,
  succession_head_sha256:checked.succession_head_sha256,
  continuity_sequence:checked.continuity_sequence,
  continuity_head_sha256:checked.continuity_head_sha256,
  ledger_sequence:checked.ledger_sequence,ledger_head_sha256:checked.ledger_head_sha256,
  latest_candidate_root_spki_sha256:checked.latest_candidate_root_spki_sha256,
  observation_count:checked.observation_count,
  root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Original signatures and externally supplied pins checked only; actual independent operations, live revocation, secure time and external custody remain unproven'};
}
module.exports={verifyAttestation,DOMAIN};
