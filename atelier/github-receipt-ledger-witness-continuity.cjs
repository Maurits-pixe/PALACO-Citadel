'use strict';
// v7.51 — append-only continuity of original signed v7.50 ledger witnesses.
// All original v7.50, v7.49, v7.48 and underlying proof is re-verified. Review only.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLedgerCheckpointWitness}=require('./github-receipt-ledger-checkpoint-witness.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','checkpoint_sha256',
 'ledger_sha256','ledger_sequence','ledger_head_sha256','ledger_floor_sequence',
 'ledger_floor_sha256','history_sequence','history_head_sha256',
 'publication_digest_sha256','receipt_count','observed_at',
 'decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=p=>p&&Number.isSafeInteger(p.sequence)&&p.sequence>0&&HEX.test(p.head||'');
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,witnessBytes,witnessTrust,sequence,previous){
 if(!verified||verified.result!=='PINNED_RECEIPT_LEDGER_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY'||
 !Buffer.isBuffer(witnessBytes)||!witnessTrust||!HEX.test(witnessTrust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Verified original signed ledger witness and prior hash required');
 let p;try{p=JSON.parse(witnessBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original signed ledger witness');}
 const e={schema:'palaco.citadel.atelier.receipt-ledger-witness-continuity-entry/1',
 sequence,previous_sha256:previous,observation_id:verified.observation_id,
 observation_sha256:sha(witnessBytes),witness_id:verified.witness_id,
 witness_spki_sha256:witnessTrust.spkiSha256,
 checkpoint_sha256:verified.checkpoint_sha256,ledger_sha256:verified.ledger_sha256,
 ledger_sequence:verified.ledger_sequence,ledger_head_sha256:verified.ledger_head_sha256,
 ledger_floor_sequence:p.ledger_floor_sequence,
 ledger_floor_sha256:p.ledger_floor_sha256,
 history_sequence:p.history_sequence,history_head_sha256:p.history_head_sha256,
 publication_digest_sha256:p.publication_digest_sha256,
 receipt_count:verified.receipt_count,observed_at:p.observed_at,
 decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(bytes,contexts,floor,latestLedgerPin,latestHistoryPin,
 latestPublicationDigest,now,spentObservations=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestLedgerPin)||!pin(latestHistoryPin)||
 !HEX.test(latestPublicationDigest||'')||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spentObservations)||
 spentObservations.some(x=>!HEX.test(x))||
 new Set(spentObservations).size!==spentObservations.length)
 throw Error('Nonzero external continuity floor and latest exact proof anchors required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed ledger witness continuity JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.receipt-ledger-witness-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized ledger witness continuity');
 const ids=new Set(spentObservations),envelopes=new Set(),signers=new Map();
 let previous=null,previousTime=-1,previousLedgerEntries=[],last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.receipt-ledger-witness-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','observation_id','observation_sha256',
    'witness_spki_sha256','checkpoint_sha256','ledger_sha256',
    'ledger_head_sha256','ledger_floor_sha256','history_head_sha256',
    'publication_digest_sha256'].some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   ['ledger_sequence','ledger_floor_sequence','history_sequence','receipt_count']
   .some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.ledger_floor_sequence>e.ledger_sequence||
   e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken ledger witness continuity linkage or HOLD boundary');
  if(ids.has(e.observation_id)||envelopes.has(e.observation_sha256))
   throw Error('Replayed or externally spent ledger witness');
  if(!c||!Buffer.isBuffer(c.witnessBytes)||
   sha(c.witnessBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.ledgerBytes)||!Buffer.isBuffer(c.checkpointBytes)||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256||
   !c.floor||c.floor.sequence!==e.ledger_floor_sequence||
   c.floor.head!==e.ledger_floor_sha256)
   throw Error('Missing original signed witness, historical ledger or pinned minimum');
  let original;
  try{original=JSON.parse(c.witnessBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed original ledger witness');}
  if(original?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at))||
   new Date(e.observed_at).toISOString().replace('.000Z','Z')!==e.observed_at)
   throw Error('Signed ledger witness time mismatch');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Ledger witness chronology rollback');
  if(signers.has(e.witness_id)&&signers.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent ledger witness key substitution');
  let rows;try{rows=JSON.parse(c.ledgerBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed historical receipt ledger');}
  if(!Array.isArray(rows)||rows.length!==e.ledger_sequence||
   rows.length<previousLedgerEntries.length||
   previousLedgerEntries.some((old,j)=>JSON.stringify(old)!==JSON.stringify(rows[j])))
   throw Error('Historical receipt ledger fork or rollback');
  const checked=verifyLedgerCheckpointWitness({
   ...c,now,spentObservationIds:[...ids],
   // Prevent local context from overriding externally pinned proof inputs.
   externalLedgerPin:{sequence:e.ledger_sequence,head:e.ledger_head_sha256},
   latestHistoryPin:{sequence:e.history_sequence,head:e.history_head_sha256},
   latestPublicationDigest:e.publication_digest_sha256
  });
  for(const field of ['observation_id','witness_id','checkpoint_sha256','ledger_sha256',
   'ledger_sequence','ledger_head_sha256','receipt_count'])
   if(checked[field]!==e[field])
    throw Error('Original signed witness contradicts continuity record');
  if(sha(c.checkpointBytes)!==e.checkpoint_sha256)
   throw Error('Original checkpoint bytes contradict witness continuity');
  previous=e.entry_sha256;previousTime=observed;previousLedgerEntries=rows;
  ids.add(e.observation_id);envelopes.add(e.observation_sha256);
  signers.set(e.witness_id,e.witness_spki_sha256);last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Ledger witness continuity rollback or divergent external floor');
 if(last.ledger_sequence!==latestLedgerPin.sequence||
 last.ledger_head_sha256!==latestLedgerPin.head||
 last.history_sequence!==latestHistoryPin.sequence||
 last.history_head_sha256!==latestHistoryPin.head||
 last.publication_digest_sha256!==latestPublicationDigest)
 throw Error('Ledger witness continuity split-view versus external latest proof anchors');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-ledger-witness-continuity-verification/1',
  result:'PINNED_RECEIPT_LEDGER_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,
  observation_count:ids.size-spentObservations.length,
  ledger_sequence:last.ledger_sequence,ledger_head_sha256:last.ledger_head_sha256,
  history_sequence:last.history_sequence,history_head_sha256:last.history_head_sha256,
  publication_digest_sha256:last.publication_digest_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided pins, trust and replay state do not prove external independence, secure time, current revocation or durable remote custody'
 });
}
module.exports={entryFor,entryHash,verifyContinuity};
