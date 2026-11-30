'use strict';
// v7.26 — signed-roster revocation continuity over every archived witness observation.
// Conservative policy: a witness currently revoked quarantines its entire historical
// observation series; no retrospective claim about time of signature is made.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-succession-witness-continuity.cjs');
const {verifyRosterChain,decode}=require('./github-witness-trust-roster.cjs');
const HEX=/^[a-f0-9]{64}$/;
function verifyRevocationContinuity(continuityBytes,contexts,continuityFloor,
 now,rosterBytes,rootTrust,latestRosterPin,spent=[]){
 // Verify every original ledger, root transition and signed observation before
 // using any external metadata to claim current witness eligibility.
 const checked=verifyContinuity(continuityBytes,contexts,continuityFloor,now,spent);
 if(!Array.isArray(rosterBytes)||rosterBytes.length<1||
 !latestRosterPin||!Number.isSafeInteger(latestRosterPin.sequence)||
 latestRosterPin.sequence<1||!HEX.test(latestRosterPin.head||'')||
 latestRosterPin.sequence!==rosterBytes.length||
 sha(rosterBytes.at(-1))!==latestRosterPin.head)
 throw Error('Latest signed roster pin must be independently exact and current');
 const verifiedRoster=verifyRosterChain(rosterBytes,rootTrust,latestRosterPin);
 if(verifiedRoster.sequence!==latestRosterPin.sequence||
 verifiedRoster.head!==latestRosterPin.head)
 throw Error('Revocation register diverged from independent latest pin');
 const states=rosterBytes.map(b=>decode(b,rootTrust));
 if(!Array.isArray(contexts)||!contexts.length)throw Error('Missing witness contexts');
 const ids=new Map(),current=states.at(-1);
 const seen=new Set();
 for(const ctx of contexts){
  if(!ctx||!Buffer.isBuffer(ctx.observationBytes)||!ctx.witnessTrust||
   typeof ctx.witnessTrust.witnessId!=='string')
   throw Error('Missing signed witness context');
  let p;try{p=JSON.parse(ctx.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed witness context');}
  const id=p?.witness_id;
  if(id!==ctx.witnessTrust.witnessId)throw Error('Claimed witness identity mismatch');
  const latest=current.entries.find(e=>e.witness_id===id);
  if(!latest||latest.status!=='ACTIVE')
   throw Error('Revoked or missing current witness: historical evidence quarantined');
  if(latest.spki_sha256!==ctx.witnessTrust.spkiSha256||
   latest.public_key_pem!==ctx.witnessTrust.publicKeyPem||
   latest.operator_domain!==ctx.witnessTrust.operatorDomain||
   current.archive_operator_domain!==ctx.witnessTrust.archiveOperatorDomain||
   latest.operator_domain===current.archive_operator_domain||
   latest.spki_sha256===rootTrust.spkiSha256)
   throw Error('Witness key or operator binding diverged from signed roster');
  if(ids.has(id)&&ids.get(id)!==latest.spki_sha256)
   throw Error('Witness identity silently re-keyed');
  ids.set(id,latest.spki_sha256);
  // Historical snapshots are independently signature-checked above. A past
  // REVOKED state must never precede an ACTIVE claim, even with matching key.
  let firstSeen=false;
  for(const state of states){
   const historical=state.entries.find(e=>e.witness_id===id);
   if(historical){
    firstSeen=true;
    if(historical.status==='REVOKED')
     throw Error('Historical revoked witness cannot be resurrected');
    if(historical.spki_sha256!==latest.spki_sha256||
     historical.operator_domain!==latest.operator_domain)
     throw Error('Historical witness key or operator changed');
   }else if(firstSeen)throw Error('Witness identity vanished from signed history');
  }
  seen.add(id);
 }
 return {schema:'palaco.citadel.atelier.witness-revocation-continuity-verification/1',
  result:'EXACT_PINNED_ACTIVE_WITNESS_HISTORY_VERIFIED_FOR_MANUAL_REVIEW_ONLY',
  roster_sequence:verifiedRoster.sequence,roster_sha256:verifiedRoster.head,
  continuity_sequence:checked.sequence,continuity_head_sha256:checked.head,
  verified_witness_count:seen.size,observation_count:checked.observation_count,
  historical_evidence_quarantine_on_revocation:true,
  root_activated:false,remote_custody_proven:false,actual_independence_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Conservative current-status verification with a supplied external latest roster pin; independent publication, historical event timing, external custody and revocation freshness are unproven'};
}
module.exports={verifyRevocationContinuity};
