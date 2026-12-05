'use strict';
// v7.57 — append-only continuity of original signed v7.56 checkpoint witnesses.
// Every v7.56-to-v7.45 proof layer is revalidated. Read-only under GO-13 HOLD/DENY.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyReceiptContinuityCheckpointWitness}=require('./github-receipt-continuity-checkpoint-witness.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','checkpoint_id',
 'checkpoint_sha256','receipt_history_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','receipt_history_floor_sequence',
 'receipt_history_floor_sha256','continuity_sequence','continuity_head_sha256',
 'ledger_sequence','ledger_head_sha256','publication_digest_sha256',
 'receipt_count','observed_at','decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
const time=x=>typeof x==='string'&&
 /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)&&
 Number.isFinite(Date.parse(x))&&new Date(x).toISOString().replace('.000Z','Z')===x;
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,witnessBytes,witnessTrust,sequence,previous){
 if(!verified||verified.result!=='PINNED_RECEIPT_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY'||
 !Buffer.isBuffer(witnessBytes)||!witnessTrust||!HEX.test(witnessTrust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Verified original signed checkpoint witness and prior hash required');
 let p;try{p=JSON.parse(witnessBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original checkpoint witness');}
 const e={
  schema:'palaco.citadel.atelier.receipt-checkpoint-witness-continuity-entry/1',
  sequence,previous_sha256:previous,observation_id:verified.observation_id,
  observation_sha256:sha(witnessBytes),witness_id:verified.witness_id,
  witness_spki_sha256:witnessTrust.spkiSha256,
  checkpoint_id:p.checkpoint_id,checkpoint_sha256:verified.checkpoint_sha256,
  receipt_history_sha256:verified.receipt_history_sha256,
  receipt_history_sequence:verified.receipt_history_sequence,
  receipt_history_head_sha256:verified.receipt_history_head_sha256,
  receipt_history_floor_sequence:p.receipt_history_floor_sequence,
  receipt_history_floor_sha256:p.receipt_history_floor_sha256,
  continuity_sequence:p.continuity_sequence,
  continuity_head_sha256:p.continuity_head_sha256,
  ledger_sequence:p.ledger_sequence,ledger_head_sha256:p.ledger_head_sha256,
  publication_digest_sha256:p.publication_digest_sha256,
  receipt_count:verified.receipt_count,observed_at:p.observed_at,
  decision:'HOLD',publication:'DENY',release_approved:false
 };
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(bytes,contexts,floor,latestReceiptPin,latestContinuityPin,
 latestLedgerPin,latestPublicationDigest,now,spentObservationIds=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestReceiptPin)||
 !pin(latestContinuityPin)||!pin(latestLedgerPin)||
 !HEX.test(latestPublicationDigest||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentObservationIds)||spentObservationIds.some(x=>!HEX.test(x))||
 new Set(spentObservationIds).size!==spentObservationIds.length)
 throw Error('Externally pinned nonzero floor, latest heads and replay registry required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint witness continuity JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.receipt-checkpoint-witness-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized checkpoint witness continuity');
 const ids=new Set(spentObservationIds),envelopes=new Set(),signerKeys=new Map();
 let previous=null,previousTime=-1,previousReceiptRows=[],last;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,FIELDS)||
   e.schema!=='palaco.citadel.atelier.receipt-checkpoint-witness-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','observation_id','observation_sha256',
    'witness_spki_sha256','checkpoint_id','checkpoint_sha256',
    'receipt_history_sha256','receipt_history_head_sha256',
    'receipt_history_floor_sha256','continuity_head_sha256',
    'ledger_head_sha256','publication_digest_sha256'].some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   ['receipt_history_sequence','receipt_history_floor_sequence',
    'continuity_sequence','ledger_sequence','receipt_count']
    .some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.receipt_history_floor_sequence>e.receipt_history_sequence||
   !time(e.observed_at)||e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken checkpoint witness hash linkage, sequence or HOLD boundary');
  if(ids.has(e.observation_id)||envelopes.has(e.observation_sha256))
   throw Error('Replayed or externally spent checkpoint witness');
  if(!c||!Buffer.isBuffer(c.witnessBytes)||
   sha(c.witnessBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.checkpointBytes)||
   sha(c.checkpointBytes)!==e.checkpoint_sha256||
   !Buffer.isBuffer(c.receiptHistoryBytes)||
   sha(c.receiptHistoryBytes)!==e.receipt_history_sha256||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256||
   !c.floor||c.floor.sequence!==e.receipt_history_floor_sequence||
   c.floor.head!==e.receipt_history_floor_sha256||
   !c.externalReceiptHistoryPin||
   c.externalReceiptHistoryPin.sequence!==e.receipt_history_sequence||
   c.externalReceiptHistoryPin.head!==e.receipt_history_head_sha256||
   !c.latestContinuityPin||c.latestContinuityPin.sequence!==e.continuity_sequence||
   c.latestContinuityPin.head!==e.continuity_head_sha256||
   !c.latestLedgerPin||c.latestLedgerPin.sequence!==e.ledger_sequence||
   c.latestLedgerPin.head!==e.ledger_head_sha256||
   c.latestPublicationDigest!==e.publication_digest_sha256)
   throw Error('Missing original signed checkpoint, witness or exact proof pins');
  let original,rows;
  try{
   original=JSON.parse(c.witnessBytes.toString('utf8')).payload;
   rows=JSON.parse(c.receiptHistoryBytes.toString('utf8')).entries;
  }catch{throw Error('Malformed original witness or receipt history');}
  if(!original||original.observed_at!==e.observed_at||
   original.checkpoint_id!==e.checkpoint_id||
   original.receipt_count!==e.receipt_count||
   !Array.isArray(rows)||rows.length!==e.receipt_history_sequence||
   rows.length<previousReceiptRows.length||
   previousReceiptRows.some((old,j)=>JSON.stringify(old)!==JSON.stringify(rows[j])))
   throw Error('Historical receipt prefix fork, rollback or original signed-field mismatch');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Checkpoint witness chronology rollback');
  if(signerKeys.has(e.witness_id)&&signerKeys.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent checkpoint witness key substitution');
  const checked=verifyReceiptContinuityCheckpointWitness({
   ...c,now,spentObservationIds:[...ids],
   // Take all external exact pins from this checked continuity entry.
   externalReceiptHistoryPin:{sequence:e.receipt_history_sequence,
    head:e.receipt_history_head_sha256},
   latestContinuityPin:{sequence:e.continuity_sequence,
    head:e.continuity_head_sha256},
   latestLedgerPin:{sequence:e.ledger_sequence,head:e.ledger_head_sha256},
   latestPublicationDigest:e.publication_digest_sha256
  });
  for(const name of ['observation_id','witness_id','checkpoint_sha256',
   'receipt_history_sha256','receipt_history_sequence',
   'receipt_history_head_sha256','receipt_count'])
   if(checked[name]!==e[name])
    throw Error('Original signed checkpoint witness contradicts continuity record');
  previous=e.entry_sha256;previousTime=observed;previousReceiptRows=rows;last=e;
  ids.add(e.observation_id);envelopes.add(e.observation_sha256);
  signerKeys.set(e.witness_id,e.witness_spki_sha256);
 }
 if(doc.entries.length<floor.sequence||
  doc.entries[floor.sequence-1].entry_sha256!==floor.head)
  throw Error('Checkpoint witness continuity rollback or divergent external floor');
 if(last.receipt_history_sequence!==latestReceiptPin.sequence||
  last.receipt_history_head_sha256!==latestReceiptPin.head||
  last.continuity_sequence!==latestContinuityPin.sequence||
  last.continuity_head_sha256!==latestContinuityPin.head||
  last.ledger_sequence!==latestLedgerPin.sequence||
  last.ledger_head_sha256!==latestLedgerPin.head||
  last.publication_digest_sha256!==latestPublicationDigest)
  throw Error('Checkpoint witness continuity split-view versus independent latest anchors');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-checkpoint-witness-continuity-verification/1',
  result:'PINNED_RECEIPT_CHECKPOINT_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,
  observation_count:ids.size-spentObservationIds.length,
  receipt_history_sequence:last.receipt_history_sequence,
  receipt_history_head_sha256:last.receipt_history_head_sha256,
  continuity_sequence:last.continuity_sequence,
  continuity_head_sha256:last.continuity_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided trust and external pins do not establish true independence, current revocation, secure time or durable custody'
 });
}
module.exports={entryFor,entryHash,verifyContinuity};
