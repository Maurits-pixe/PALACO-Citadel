'use strict';
// v7.39 — chained, read-only succession of separately signed v7.38 checkpoints.
// Every original Ed25519 checkpoint and its complete signed provenance reverified.
// No key rotation, root activation, trust publication or release is performed.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyCheckpoint}=require('./github-attester-transition-continuity-checkpoint.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','checkpoint_id',
 'checkpoint_sha256','witness_id','witness_spki_sha256','continuity_sha256',
 'continuity_sequence','continuity_head_sha256','continuity_floor_sequence',
 'continuity_floor_sha256','ledger_sequence','ledger_head_sha256',
 'latest_candidate_root_spki_sha256','observed_at',
 'decision','publication','release_approved'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,checkpointBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(checkpointBytes)||!verified||!trust||
 !HEX.test(trust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original signed checkpoint, signer pin and predecessor required');
 let p;try{p=JSON.parse(checkpointBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original checkpoint payload');}
 const e={schema:'palaco.citadel.atelier.transition-continuity-checkpoint-succession-entry/1',
  sequence,previous_sha256:previous,checkpoint_id:verified.checkpoint_id,
  checkpoint_sha256:sha(checkpointBytes),
  witness_id:verified.witness_id,witness_spki_sha256:trust.spkiSha256,
  continuity_sha256:verified.continuity_sha256,
  continuity_sequence:verified.continuity_sequence,
  continuity_head_sha256:verified.continuity_head_sha256,
  continuity_floor_sequence:verified.continuity_floor_sequence,
  continuity_floor_sha256:verified.continuity_floor_sha256,
  ledger_sequence:verified.ledger_sequence,
  ledger_head_sha256:verified.ledger_head_sha256,
  latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
  observed_at:p.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);
 return e;
}
function verifySuccession(bytes,contexts,floor,latestContinuityPin,latestLedgerPin,
 now,spentCheckpointIds=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!floor||
 !Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !latestContinuityPin||!Number.isSafeInteger(latestContinuityPin.sequence)||
 latestContinuityPin.sequence<1||!HEX.test(latestContinuityPin.head||'')||
 !latestLedgerPin||!Number.isSafeInteger(latestLedgerPin.sequence)||
 latestLedgerPin.sequence<1||!HEX.test(latestLedgerPin.head||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
 new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
 throw Error('Externally pinned nonzero checkpoint succession floor and exact latest heads required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint succession JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.transition-continuity-checkpoint-succession/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized checkpoint succession');
 const ids=new Set(),envelopes=new Set(),identityPins=new Map();
 let previousHash=null,previousTime=-1,previousContinuity=[],previousLedger=[],last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.transition-continuity-checkpoint-succession-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previousHash||
   ['entry_sha256','checkpoint_id','checkpoint_sha256','witness_spki_sha256',
    'continuity_sha256','continuity_head_sha256','continuity_floor_sha256',
    'ledger_head_sha256','latest_candidate_root_spki_sha256']
    .some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   !Number.isSafeInteger(e.continuity_sequence)||e.continuity_sequence<1||
   !Number.isSafeInteger(e.continuity_floor_sequence)||
   e.continuity_floor_sequence<1||
   e.continuity_floor_sequence>e.continuity_sequence||
   !Number.isSafeInteger(e.ledger_sequence)||e.ledger_sequence<1||
   e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Invalid checkpoint succession entry or broken hash link');
  if(ids.has(e.checkpoint_id)||envelopes.has(e.checkpoint_sha256)||
   spentCheckpointIds.includes(e.checkpoint_id))
   throw Error('Replayed or externally spent continuity checkpoint');
  if(!c||!Buffer.isBuffer(c.checkpointBytes)||
   sha(c.checkpointBytes)!==e.checkpoint_sha256||
   !Buffer.isBuffer(c.continuityBytes)||!Array.isArray(c.continuityContexts)||
   !c.checkpointTrust||c.checkpointTrust.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing original signed checkpoint or externally pinned witness');
  let payload;try{payload=JSON.parse(c.checkpointBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed checkpoint JSON');}
  if(payload?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Signed checkpoint timestamp contradicts its record');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Checkpoint succession chronology rollback');
  if(identityPins.has(e.witness_id)&&identityPins.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent checkpoint witness key substitution');
  let continuity;try{continuity=JSON.parse(c.continuityBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed historic continuity bytes');}
  if(!Array.isArray(continuity)||continuity.length!==e.continuity_sequence||
   continuity.length<previousContinuity.length||
   previousContinuity.some((entry,j)=>JSON.stringify(entry)!==JSON.stringify(continuity[j])))
   throw Error('Witness continuity history fork or rollback');
  if(c.continuityContexts.length!==continuity.length)
   throw Error('Missing original signed continuity witness contexts');
  const latestContext=c.continuityContexts.at(-1);
  let ledger;try{ledger=JSON.parse(latestContext?.ledgerBytes?.toString('utf8')).entries;}
  catch{throw Error('Missing original transition ledger');}
  if(!Array.isArray(ledger)||ledger.length!==e.ledger_sequence||
   ledger.length<previousLedger.length||
   previousLedger.some((entry,j)=>JSON.stringify(entry)!==JSON.stringify(ledger[j])))
   throw Error('Attester transition ledger fork or rollback');
  const verified=verifyCheckpoint(c.continuityBytes,c.continuityContexts,
   {sequence:e.continuity_floor_sequence,head:e.continuity_floor_sha256},
   {sequence:e.ledger_sequence,head:e.ledger_head_sha256},
   now,c.checkpointBytes,c.checkpointTrust,[...ids,...spentCheckpointIds],
   c.spentObservationIds||[]);
  if(verified.checkpoint_id!==e.checkpoint_id||
   verified.witness_id!==e.witness_id||
   verified.continuity_sha256!==e.continuity_sha256||
   verified.continuity_sequence!==e.continuity_sequence||
   verified.continuity_head_sha256!==e.continuity_head_sha256||
   verified.continuity_floor_sequence!==e.continuity_floor_sequence||
   verified.continuity_floor_sha256!==e.continuity_floor_sha256||
   verified.ledger_sequence!==e.ledger_sequence||
   verified.ledger_head_sha256!==e.ledger_head_sha256||
   verified.latest_candidate_root_spki_sha256!==e.latest_candidate_root_spki_sha256)
   throw Error('Signed checkpoint contradicts historical succession record');
  ids.add(e.checkpoint_id);envelopes.add(e.checkpoint_sha256);
  identityPins.set(e.witness_id,e.witness_spki_sha256);
  previousHash=e.entry_sha256;previousTime=observed;
  previousContinuity=continuity;previousLedger=ledger;last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Checkpoint succession rollback or divergent external floor');
 if(last.continuity_sequence!==latestContinuityPin.sequence||
 last.continuity_head_sha256!==latestContinuityPin.head||
 last.ledger_sequence!==latestLedgerPin.sequence||
 last.ledger_head_sha256!==latestLedgerPin.head)
 throw Error('Checkpoint succession split-view versus independently pinned latest heads');
 return {schema:'palaco.citadel.atelier.transition-continuity-checkpoint-succession-verification/1',
  result:'PINNED_TRANSITION_CONTINUITY_CHECKPOINT_SUCCESSION_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previousHash,checkpoint_count:ids.size,
  continuity_sequence:last.continuity_sequence,
  continuity_head_sha256:last.continuity_head_sha256,
  ledger_sequence:last.ledger_sequence,ledger_head_sha256:last.ledger_head_sha256,
  latest_candidate_root_spki_sha256:last.latest_candidate_root_spki_sha256,
  successor_root_activated:false,transition_authorized:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline review against externally supplied exact history pins; actual independence, secure time, off-site custody and release remain unproven'};
}
module.exports={entryFor,entryHash,verifySuccession};
