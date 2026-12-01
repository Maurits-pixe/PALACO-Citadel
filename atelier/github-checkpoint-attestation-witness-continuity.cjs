'use strict';
// v7.45 — read-only append-only continuity of original signed v7.44 observations.
// Re-verifies every original Ed25519 witness and the full signed trust lineage.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitness}=require('./github-checkpoint-attestation-succession-witness.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256',
 'attestation_succession_sha256','attestation_succession_sequence',
 'attestation_succession_head_sha256','attestation_succession_floor_sequence',
 'attestation_succession_floor_sha256','lineage_sequence','lineage_head_sha256',
 'checkpoint_succession_sequence','checkpoint_succession_head_sha256',
 'continuity_sequence','continuity_head_sha256','transition_ledger_sequence',
 'transition_ledger_head_sha256','latest_candidate_root_spki_sha256',
 'observed_at','decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,observationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(observationBytes)||!verified||!trust||
 !HEX.test(trust.spkiSha256||'')||!Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original signed attestation witness and historical predecessor required');
 let payload;try{payload=JSON.parse(observationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original attestation witness payload');}
 const e={schema:'palaco.citadel.atelier.checkpoint-attestation-witness-continuity-entry/1',
 sequence,previous_sha256:previous,observation_id:verified.observation_id,
 observation_sha256:sha(observationBytes),witness_id:verified.witness_id,
 witness_spki_sha256:trust.spkiSha256,
 attestation_succession_sha256:verified.attestation_succession_sha256,
 attestation_succession_sequence:verified.attestation_succession_sequence,
 attestation_succession_head_sha256:verified.attestation_succession_head_sha256,
 attestation_succession_floor_sequence:verified.attestation_succession_floor_sequence,
 attestation_succession_floor_sha256:verified.attestation_succession_floor_sha256,
 lineage_sequence:verified.lineage_sequence,lineage_head_sha256:verified.lineage_head_sha256,
 checkpoint_succession_sequence:verified.checkpoint_succession_sequence,
 checkpoint_succession_head_sha256:verified.checkpoint_succession_head_sha256,
 continuity_sequence:verified.continuity_sequence,
 continuity_head_sha256:verified.continuity_head_sha256,
 transition_ledger_sequence:verified.transition_ledger_sequence,
 transition_ledger_head_sha256:verified.transition_ledger_head_sha256,
 latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
 observed_at:payload.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(bytes,contexts,floor,latestAttestationPin,latestLineagePin,
 latestCheckpointPin,latestContinuityPin,latestLedgerPin,now,spent=[]){
 const validPin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!validPin(floor)||!validPin(latestAttestationPin)||
 !validPin(latestLineagePin)||!validPin(latestCheckpointPin)||
 !validPin(latestContinuityPin)||!validPin(latestLedgerPin)||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spent)||
 spent.some(x=>!HEX.test(x))||new Set(spent).size!==spent.length)
 throw Error('Externally pinned nonzero witness continuity floor and exact latest heads required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed attestation witness continuity JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.checkpoint-attestation-witness-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized attestation witness continuity');
 const ids=new Set(),proofs=new Set(),identities=new Map();
 let previousHash=null,previousTime=-1,previousAttestations=[],last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.checkpoint-attestation-witness-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previousHash||
   ['entry_sha256','observation_id','observation_sha256','witness_spki_sha256',
    'attestation_succession_sha256','attestation_succession_head_sha256',
    'attestation_succession_floor_sha256','lineage_head_sha256',
    'checkpoint_succession_head_sha256','continuity_head_sha256',
    'transition_ledger_head_sha256','latest_candidate_root_spki_sha256']
    .some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   ['attestation_succession_sequence','attestation_succession_floor_sequence',
    'lineage_sequence','checkpoint_succession_sequence','continuity_sequence',
    'transition_ledger_sequence'].some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.attestation_succession_floor_sequence>e.attestation_succession_sequence||
   e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Invalid witness continuity entry, hash linkage or HOLD boundary');
  if(ids.has(e.observation_id)||proofs.has(e.observation_sha256)||
   spent.includes(e.observation_id))
   throw Error('Replayed or externally spent attestation succession witness');
  if(!c||!Buffer.isBuffer(c.observationBytes)||
   sha(c.observationBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.attestationSuccessionBytes)||
   !Array.isArray(c.attestationContexts)||
   c.attestationContexts.length!==e.attestation_succession_sequence||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing original signed attestation witness or signer pin');
  let payload;try{payload=JSON.parse(c.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed attestation witness');}
  if(payload?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Signed attestation witness timestamp mismatch');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Attestation witness chronology rollback');
  if(identities.has(e.witness_id)&&identities.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent attestation witness key substitution');
  let entries;try{
   entries=JSON.parse(c.attestationSuccessionBytes.toString('utf8')).entries;
  }catch{throw Error('Malformed original attestation succession');}
  if(!Array.isArray(entries)||entries.length!==e.attestation_succession_sequence||
   entries.length<previousAttestations.length||
   previousAttestations.some((old,j)=>JSON.stringify(old)!==JSON.stringify(entries[j])))
   throw Error('Historical attestation succession fork or rollback');
  const checked=verifyWitness(c.attestationSuccessionBytes,c.attestationContexts,
   {sequence:e.attestation_succession_floor_sequence,
    head:e.attestation_succession_floor_sha256},
   {sequence:e.lineage_sequence,head:e.lineage_head_sha256},
   {sequence:e.checkpoint_succession_sequence,head:e.checkpoint_succession_head_sha256},
   {sequence:e.continuity_sequence,head:e.continuity_head_sha256},
   {sequence:e.transition_ledger_sequence,head:e.transition_ledger_head_sha256},
   now,c.observationBytes,c.witnessTrust,[...ids,...spent],c.spentAttestations||[]);
  for(const field of ['observation_id','witness_id','attestation_succession_sha256',
   'attestation_succession_sequence','attestation_succession_head_sha256',
   'attestation_succession_floor_sequence','attestation_succession_floor_sha256',
   'lineage_sequence','lineage_head_sha256','checkpoint_succession_sequence',
   'checkpoint_succession_head_sha256','continuity_sequence','continuity_head_sha256',
   'transition_ledger_sequence','transition_ledger_head_sha256',
   'latest_candidate_root_spki_sha256'])
   if(checked[field]!==e[field])
    throw Error('Original signed witness contradicts continuity record');
  previousHash=e.entry_sha256;previousTime=observed;previousAttestations=entries;
  ids.add(e.observation_id);proofs.add(e.observation_sha256);
  identities.set(e.witness_id,e.witness_spki_sha256);last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Attestation witness continuity rollback or divergent external floor');
 for(const [prefix,pin] of [
  ['attestation_succession',latestAttestationPin],['lineage',latestLineagePin],
  ['checkpoint_succession',latestCheckpointPin],['continuity',latestContinuityPin],
  ['transition_ledger',latestLedgerPin]])
  if(last[prefix+'_sequence']!==pin.sequence||
   last[prefix+'_head_sha256']!==pin.head)
   throw Error('Attestation witness continuity split-view versus external '+prefix+' pin');
 return {schema:'palaco.citadel.atelier.checkpoint-attestation-witness-continuity-verification/1',
  result:'PINNED_CHECKPOINT_ATTESTATION_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previousHash,observation_count:ids.size,
  attestation_succession_sequence:last.attestation_succession_sequence,
  attestation_succession_head_sha256:last.attestation_succession_head_sha256,
  lineage_sequence:last.lineage_sequence,lineage_head_sha256:last.lineage_head_sha256,
  checkpoint_succession_sequence:last.checkpoint_succession_sequence,
  checkpoint_succession_head_sha256:last.checkpoint_succession_head_sha256,
  continuity_sequence:last.continuity_sequence,continuity_head_sha256:last.continuity_head_sha256,
  transition_ledger_sequence:last.transition_ledger_sequence,
  transition_ledger_head_sha256:last.transition_ledger_head_sha256,
  latest_candidate_root_spki_sha256:last.latest_candidate_root_spki_sha256,
  root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Signed historic witnesses verified against caller-supplied external pins. Actual independence, trusted time, live revocation, durable replay registry and off-site custody remain unproven'};
}
module.exports={entryFor,entryHash,verifyContinuity};
