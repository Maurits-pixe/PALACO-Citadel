'use strict';
// v7.75 — append-only continuity for original independently signed v7.74 witnesses.
// Read-only rechecks every signature in the original upstream lineage. GO-13 HOLD/DENY.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyAttestationContinuityCheckpointWitness}=require('./github-attestation-witness-attestation-continuity-checkpoint-witness.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','checkpoint_id',
 'checkpoint_sha256','attestation_history_sha256','attestation_history_sequence',
 'attestation_history_head_sha256','attestation_history_floor_sequence',
 'attestation_history_floor_sha256','witness_history_sequence',
 'witness_history_head_sha256','publication_history_sequence',
 'publication_history_head_sha256','upstream_witness_sequence',
 'upstream_witness_head_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','publication_digest_sha256','attestation_count',
 'observed_at','decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
const time=x=>typeof x==='string'&&
 /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)&&
 Number.isFinite(Date.parse(x))&&new Date(x).toISOString().replace('.000Z','Z')===x;
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,witnessBytes,witnessTrust,sequence,previous){
 if(!verified||verified.result!=='PINNED_ATTESTATION_WITNESS_ATTESTATION_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY'||
 !Buffer.isBuffer(witnessBytes)||!witnessTrust||!HEX.test(witnessTrust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Verified original signed attestation checkpoint witness required');
 let p;
 try{p=JSON.parse(witnessBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original signed witness');}
 const e={
  schema:'palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity-entry/1',
  sequence,previous_sha256:previous,observation_id:verified.observation_id,
  observation_sha256:sha(witnessBytes),witness_id:verified.witness_id,
  witness_spki_sha256:witnessTrust.spkiSha256,
  checkpoint_id:p.checkpoint_id,checkpoint_sha256:verified.checkpoint_sha256,
  attestation_history_sha256:verified.attestation_history_sha256,
  attestation_history_sequence:verified.attestation_history_sequence,
  attestation_history_head_sha256:verified.attestation_history_head_sha256,
  attestation_history_floor_sequence:p.attestation_history_floor_sequence,
  attestation_history_floor_sha256:p.attestation_history_floor_sha256,
  witness_history_sequence:p.witness_history_sequence,
  witness_history_head_sha256:p.witness_history_head_sha256,
  publication_history_sequence:p.publication_history_sequence,
  publication_history_head_sha256:p.publication_history_head_sha256,
  upstream_witness_sequence:p.upstream_witness_sequence,
  upstream_witness_head_sha256:p.upstream_witness_head_sha256,
  receipt_history_sequence:p.receipt_history_sequence,
  receipt_history_head_sha256:p.receipt_history_head_sha256,
  publication_digest_sha256:p.publication_digest_sha256,
  attestation_count:verified.attestation_count,observed_at:p.observed_at,
  decision:'HOLD',publication:'DENY',release_approved:false
 };
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(bytes,contexts,floor,latestAttestationPin,latestWitnessPin,
 latestPublicationPin,latestUpstreamWitnessPin,latestReceiptPin,
 latestPublicationDigest,now,spentObservationIds=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestAttestationPin)||
 !pin(latestWitnessPin)||!pin(latestPublicationPin)||
 !pin(latestUpstreamWitnessPin)||!pin(latestReceiptPin)||
 !HEX.test(latestPublicationDigest||'')||!Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentObservationIds)||spentObservationIds.some(x=>!HEX.test(x))||
 new Set(spentObservationIds).size!==spentObservationIds.length)
 throw Error('Externally pinned nonzero history floor, current heads and replay state required');
 let doc;
 try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed attestation witness continuity JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized attestation witness continuity');
 const ids=new Set(spentObservationIds),envelopes=new Set(),signerKeys=new Map();
 let previous=null,previousTime=-1,previousAttestationRows=[],last;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,FIELDS)||
   e.schema!=='palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','observation_id','observation_sha256','witness_spki_sha256',
    'checkpoint_id','checkpoint_sha256','attestation_history_sha256',
    'attestation_history_head_sha256','attestation_history_floor_sha256',
    'witness_history_head_sha256','publication_history_head_sha256',
    'upstream_witness_head_sha256','receipt_history_head_sha256',
    'publication_digest_sha256'].some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   ['attestation_history_sequence','attestation_history_floor_sequence',
    'witness_history_sequence','publication_history_sequence',
    'upstream_witness_sequence','receipt_history_sequence','attestation_count']
    .some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.attestation_history_floor_sequence>e.attestation_history_sequence||
   !time(e.observed_at)||e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken attestation checkpoint witness chain, sequence or HOLD boundary');
  if(ids.has(e.observation_id)||envelopes.has(e.observation_sha256))
   throw Error('Replayed or externally spent attestation checkpoint witness');
  if(!c||!Buffer.isBuffer(c.witnessBytes)||
   sha(c.witnessBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.checkpointBytes)||
   sha(c.checkpointBytes)!==e.checkpoint_sha256||
   c.externalCheckpointSha256!==e.checkpoint_sha256||
   !Buffer.isBuffer(c.attestationHistoryBytes)||
   sha(c.attestationHistoryBytes)!==e.attestation_history_sha256||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256||
   !c.floor||c.floor.sequence!==e.attestation_history_floor_sequence||
   c.floor.head!==e.attestation_history_floor_sha256||
   !c.externalAttestationHistoryPin||
   c.externalAttestationHistoryPin.sequence!==e.attestation_history_sequence||
   c.externalAttestationHistoryPin.head!==e.attestation_history_head_sha256||
   !c.latestWitnessPin||c.latestWitnessPin.sequence!==e.witness_history_sequence||
   c.latestWitnessPin.head!==e.witness_history_head_sha256||
   !c.latestPublicationPin||
   c.latestPublicationPin.sequence!==e.publication_history_sequence||
   c.latestPublicationPin.head!==e.publication_history_head_sha256||
   !c.latestUpstreamWitnessPin||
   c.latestUpstreamWitnessPin.sequence!==e.upstream_witness_sequence||
   c.latestUpstreamWitnessPin.head!==e.upstream_witness_head_sha256||
   !c.latestReceiptPin||c.latestReceiptPin.sequence!==e.receipt_history_sequence||
   c.latestReceiptPin.head!==e.receipt_history_head_sha256||
   c.latestPublicationDigest!==e.publication_digest_sha256)
   throw Error('Missing original signed witness or exact historical evidence pins');
  let original,rows;
  try{
   original=JSON.parse(c.witnessBytes.toString('utf8')).payload;
   rows=JSON.parse(c.attestationHistoryBytes.toString('utf8')).entries;
  }catch{throw Error('Malformed original witness or attestation history');}
  if(!original||original.observed_at!==e.observed_at||
   original.checkpoint_id!==e.checkpoint_id||
   original.attestation_count!==e.attestation_count||
   !Array.isArray(rows)||rows.length!==e.attestation_history_sequence||
   rows.length<previousAttestationRows.length||
   previousAttestationRows.some((old,j)=>JSON.stringify(old)!==JSON.stringify(rows[j])))
   throw Error('Historical attestation prefix fork, rollback or original signed-field mismatch');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Attestation checkpoint witness chronology rollback');
  if(signerKeys.has(e.witness_id)&&signerKeys.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent attestation checkpoint witness signer-key substitution');
  const checked=verifyAttestationContinuityCheckpointWitness({
   ...c,now,spentObservationIds:[...ids],
   // Verify original supplied pins above BEFORE binding the corresponding record claims.
   externalCheckpointSha256:e.checkpoint_sha256,
   externalAttestationHistoryPin:{sequence:e.attestation_history_sequence,
    head:e.attestation_history_head_sha256},
   latestWitnessPin:{sequence:e.witness_history_sequence,
    head:e.witness_history_head_sha256},
   latestPublicationPin:{sequence:e.publication_history_sequence,
    head:e.publication_history_head_sha256},
   latestUpstreamWitnessPin:{sequence:e.upstream_witness_sequence,
    head:e.upstream_witness_head_sha256},
   latestReceiptPin:{sequence:e.receipt_history_sequence,
    head:e.receipt_history_head_sha256},
   latestPublicationDigest:e.publication_digest_sha256
  });
  for(const name of ['observation_id','witness_id','checkpoint_sha256',
   'attestation_history_sha256','attestation_history_sequence',
   'attestation_history_head_sha256','attestation_count'])
   if(checked[name]!==e[name])
    throw Error('Original signed attestation checkpoint witness contradicts history');
  previous=e.entry_sha256;previousTime=observed;last=e;
  previousAttestationRows=rows;ids.add(e.observation_id);
  envelopes.add(e.observation_sha256);signerKeys.set(e.witness_id,e.witness_spki_sha256);
 }
 if(doc.entries.length<floor.sequence||
  doc.entries[floor.sequence-1].entry_sha256!==floor.head)
  throw Error('Attestation checkpoint witness rollback or divergent external floor');
 if(last.attestation_history_sequence!==latestAttestationPin.sequence||
  last.attestation_history_head_sha256!==latestAttestationPin.head||
  last.witness_history_sequence!==latestWitnessPin.sequence||
  last.witness_history_head_sha256!==latestWitnessPin.head||
  last.publication_history_sequence!==latestPublicationPin.sequence||
  last.publication_history_head_sha256!==latestPublicationPin.head||
  last.upstream_witness_sequence!==latestUpstreamWitnessPin.sequence||
  last.upstream_witness_head_sha256!==latestUpstreamWitnessPin.head||
  last.receipt_history_sequence!==latestReceiptPin.sequence||
  last.receipt_history_head_sha256!==latestReceiptPin.head||
  last.publication_digest_sha256!==latestPublicationDigest)
  throw Error('Attestation checkpoint witness split-view versus external latest proof anchors');
 return Object.freeze({
  schema:'palaco.citadel.atelier.attestation-witness-attestation-checkpoint-continuity-verification/1',
  result:'PINNED_ATTESTATION_WITNESS_ATTESTATION_CHECKPOINT_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,
  observation_count:ids.size-spentObservationIds.length,
  attestation_history_sequence:last.attestation_history_sequence,
  attestation_history_head_sha256:last.attestation_history_head_sha256,
  witness_history_sequence:last.witness_history_sequence,
  witness_history_head_sha256:last.witness_history_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided trust and independent pins do not prove actual off-site custody, secure time or current revocation'
 });
}
module.exports={entryFor,entryHash,verifyContinuity};
