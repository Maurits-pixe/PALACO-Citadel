'use strict';
// v7.72 — SHA-256 continuity of original independently signed v7.65 attestations.
// Read-only revalidation of the entire signed proof lineage; GO-13 HOLD/DENY.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyCheckpointAttestation}=require('./github-attestation-witness-checkpoint-attestation.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','sequence','previous_sha256','entry_sha256','attestation_id',
 'attestation_sha256','attester_id','attester_spki_sha256','checkpoint_id',
 'checkpoint_sha256','witness_history_sha256','witness_history_sequence',
 'witness_history_head_sha256','witness_history_floor_sequence',
 'witness_history_floor_sha256','publication_history_sequence',
 'publication_history_head_sha256','upstream_witness_sequence',
 'upstream_witness_head_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','publication_digest_sha256','observation_count',
 'observed_at','decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
const time=x=>typeof x==='string'&&
 /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)&&
 Number.isFinite(Date.parse(x))&&new Date(x).toISOString().replace('.000Z','Z')===x;
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,attestationBytes,attesterTrust,sequence,previous){
 if(!verified||verified.result!=='PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTED_FOR_REVIEW_ONLY'||
 !Buffer.isBuffer(attestationBytes)||!attesterTrust||
 !HEX.test(attesterTrust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Verified original signed checkpoint attestation required');
 let p;
 try{p=JSON.parse(attestationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original checkpoint attestation');}
 const e={
  schema:'palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity-entry/1',
  sequence,previous_sha256:previous,attestation_id:verified.attestation_id,
  attestation_sha256:sha(attestationBytes),attester_id:verified.attester_id,
  attester_spki_sha256:attesterTrust.spkiSha256,
  checkpoint_id:p.checkpoint_id,checkpoint_sha256:verified.checkpoint_sha256,
  witness_history_sha256:verified.witness_history_sha256,
  witness_history_sequence:verified.witness_history_sequence,
  witness_history_head_sha256:verified.witness_history_head_sha256,
  witness_history_floor_sequence:p.witness_history_floor_sequence,
  witness_history_floor_sha256:p.witness_history_floor_sha256,
  publication_history_sequence:p.publication_history_sequence,
  publication_history_head_sha256:p.publication_history_head_sha256,
  upstream_witness_sequence:p.upstream_witness_sequence,
  upstream_witness_head_sha256:p.upstream_witness_head_sha256,
  receipt_history_sequence:p.receipt_history_sequence,
  receipt_history_head_sha256:p.receipt_history_head_sha256,
  publication_digest_sha256:p.publication_digest_sha256,
  observation_count:verified.observation_count,observed_at:p.observed_at,
  decision:'HOLD',publication:'DENY',release_approved:false
 };
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(bytes,contexts,floor,latestWitnessPin,latestPublicationPin,
 latestUpstreamWitnessPin,latestReceiptPin,latestPublicationDigest,now,
 spentAttestationIds=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestWitnessPin)||
 !pin(latestPublicationPin)||!pin(latestUpstreamWitnessPin)||
 !pin(latestReceiptPin)||!HEX.test(latestPublicationDigest||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentAttestationIds)||
 spentAttestationIds.some(x=>!HEX.test(x))||
 new Set(spentAttestationIds).size!==spentAttestationIds.length)
 throw Error('Independent nonzero external proof floor/latest pins and replay registry required');
 let doc;
 try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed publication attestation continuity JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized publication attestation continuity history');
 const ids=new Set(spentAttestationIds),envelopes=new Set(),signerKeys=new Map();
 let previous=null,previousTime=-1,previousWitnessRows=[],last;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,FIELDS)||
   e.schema!=='palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','attestation_id','attestation_sha256','attester_spki_sha256',
    'checkpoint_id','checkpoint_sha256','witness_history_sha256',
    'witness_history_head_sha256','witness_history_floor_sha256',
    'publication_history_head_sha256','upstream_witness_head_sha256',
    'receipt_history_head_sha256','publication_digest_sha256']
    .some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.attester_id||'')||
   ['witness_history_sequence','witness_history_floor_sequence',
    'publication_history_sequence','upstream_witness_sequence',
    'receipt_history_sequence','observation_count']
    .some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.witness_history_floor_sequence>e.witness_history_sequence||
   !time(e.observed_at)||e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken publication attestation history chain, sequence or HOLD boundary');
  if(ids.has(e.attestation_id)||envelopes.has(e.attestation_sha256))
   throw Error('Replayed or externally spent publication checkpoint attestation');
  if(!c||!Buffer.isBuffer(c.attestationBytes)||
   sha(c.attestationBytes)!==e.attestation_sha256||
   !Buffer.isBuffer(c.checkpointBytes)||
   sha(c.checkpointBytes)!==e.checkpoint_sha256||
   c.externalCheckpointSha256!==e.checkpoint_sha256||
   !Buffer.isBuffer(c.witnessHistoryBytes)||
   sha(c.witnessHistoryBytes)!==e.witness_history_sha256||
   !c.attesterTrust||c.attesterTrust.spkiSha256!==e.attester_spki_sha256||
   !c.floor||c.floor.sequence!==e.witness_history_floor_sequence||
   c.floor.head!==e.witness_history_floor_sha256||
   !c.externalWitnessHistoryPin||
   c.externalWitnessHistoryPin.sequence!==e.witness_history_sequence||
   c.externalWitnessHistoryPin.head!==e.witness_history_head_sha256||
   !c.latestPublicationPin||
   c.latestPublicationPin.sequence!==e.publication_history_sequence||
   c.latestPublicationPin.head!==e.publication_history_head_sha256||
   !c.latestWitnessPin||
   c.latestWitnessPin.sequence!==e.upstream_witness_sequence||
   c.latestWitnessPin.head!==e.upstream_witness_head_sha256||
   !c.latestReceiptPin||
   c.latestReceiptPin.sequence!==e.receipt_history_sequence||
   c.latestReceiptPin.head!==e.receipt_history_head_sha256||
   c.latestPublicationDigest!==e.publication_digest_sha256)
   throw Error('Missing original signed attestation or exact independent proof pins');
  let original,rows;
  try{
   original=JSON.parse(c.attestationBytes.toString('utf8')).payload;
   rows=JSON.parse(c.witnessHistoryBytes.toString('utf8')).entries;
  }catch{throw Error('Malformed original signed attestation or witness history');}
  if(!original||original.observed_at!==e.observed_at||
   original.checkpoint_id!==e.checkpoint_id||
   original.observation_count!==e.observation_count||
   !Array.isArray(rows)||rows.length!==e.witness_history_sequence||
   rows.length<previousWitnessRows.length||
   previousWitnessRows.some((old,j)=>JSON.stringify(old)!==JSON.stringify(rows[j])))
   throw Error('Historical witness prefix fork, rollback or original signed-field mismatch');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Publication attestation chronology rollback');
  if(signerKeys.has(e.attester_id)&&signerKeys.get(e.attester_id)!==e.attester_spki_sha256)
   throw Error('Silent publication attestation signer-key substitution');
  const checked=verifyCheckpointAttestation({
   ...c,now,spentAttestationIds:[...ids],
   // These pins must also exactly match the original context values above.
   externalCheckpointSha256:e.checkpoint_sha256,
   externalWitnessHistoryPin:{sequence:e.witness_history_sequence,
    head:e.witness_history_head_sha256},
   latestPublicationPin:{sequence:e.publication_history_sequence,
    head:e.publication_history_head_sha256},
   latestWitnessPin:{sequence:e.upstream_witness_sequence,
    head:e.upstream_witness_head_sha256},
   latestReceiptPin:{sequence:e.receipt_history_sequence,
    head:e.receipt_history_head_sha256},
   latestPublicationDigest:e.publication_digest_sha256
  });
  for(const name of ['attestation_id','attester_id','checkpoint_sha256',
   'witness_history_sha256','witness_history_sequence',
   'witness_history_head_sha256','observation_count'])
   if(checked[name]!==e[name])
    throw Error('Original signed attestation contradicts continuity record');
  previous=e.entry_sha256;previousTime=observed;last=e;
  previousWitnessRows=rows;ids.add(e.attestation_id);
  envelopes.add(e.attestation_sha256);
  signerKeys.set(e.attester_id,e.attester_spki_sha256);
 }
 if(doc.entries.length<floor.sequence||
  doc.entries[floor.sequence-1].entry_sha256!==floor.head)
  throw Error('Publication attestation continuity rollback or divergent external floor');
 if(last.witness_history_sequence!==latestWitnessPin.sequence||
  last.witness_history_head_sha256!==latestWitnessPin.head||
  last.publication_history_sequence!==latestPublicationPin.sequence||
  last.publication_history_head_sha256!==latestPublicationPin.head||
  last.upstream_witness_sequence!==latestUpstreamWitnessPin.sequence||
  last.upstream_witness_head_sha256!==latestUpstreamWitnessPin.head||
  last.receipt_history_sequence!==latestReceiptPin.sequence||
  last.receipt_history_head_sha256!==latestReceiptPin.head||
  last.publication_digest_sha256!==latestPublicationDigest)
  throw Error('Publication attestation continuity split-view versus external latest proof anchors');
 return Object.freeze({
  schema:'palaco.citadel.atelier.attestation-witness-checkpoint-attestation-continuity-verification/1',
  result:'PINNED_ATTESTATION_WITNESS_CHECKPOINT_ATTESTATION_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,
  attestation_count:ids.size-spentAttestationIds.length,
  witness_history_sequence:last.witness_history_sequence,
  witness_history_head_sha256:last.witness_history_head_sha256,
  publication_history_sequence:last.publication_history_sequence,
  publication_history_head_sha256:last.publication_history_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided signers, external pins and replay tracking do not prove actual off-site custody, trusted time or live revocation'
 });
}
module.exports={entryFor,entryHash,verifyContinuity};
