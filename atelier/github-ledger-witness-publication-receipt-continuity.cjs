'use strict';
// v7.54 — append-only history of original v7.53 dual-signed publication receipts.
// Read-only re-verification of every upstream checkpoint and signed proof.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyPublicationReceipts}=require('./github-ledger-witness-checkpoint-publication-receipts.cjs');
const HEX=/^[0-9a-f]{64}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256',
 'checkpoint_id','checkpoint_sha256','continuity_sha256','continuity_sequence',
 'continuity_head_sha256','continuity_floor_sequence','continuity_floor_sha256',
 'ledger_sequence','ledger_head_sha256','publication_digest_sha256',
 'receipt_a_id','receipt_b_id','receipt_a_sha256','receipt_b_sha256',
 'observed_at','decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
const timestamp=x=>typeof x==='string'&&
 /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)&&
 Number.isFinite(Date.parse(x))&&new Date(x).toISOString().replace('.000Z','Z')===x;
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,receipts,sequence,previous){
 if(!verified||verified.result!==
 'TWO_SIGNED_LEDGER_WITNESS_CHECKPOINT_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY'||
 !Array.isArray(receipts)||receipts.length!==2||
 receipts.some(x=>!Buffer.isBuffer(x))||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original dual-signed checkpoint receipts and predecessor required');
 let p;
 try{p=receipts.map(x=>JSON.parse(x.toString('utf8')).payload);}
 catch{throw Error('Malformed original signed publication receipts');}
 const e={
  schema:'palaco.citadel.atelier.ledger-witness-publication-receipt-continuity-entry/1',
  sequence,previous_sha256:previous,checkpoint_id:p[0].checkpoint_id,
  checkpoint_sha256:verified.checkpoint_sha256,
  continuity_sha256:verified.continuity_sha256,
  continuity_sequence:verified.continuity_sequence,
  continuity_head_sha256:verified.continuity_head_sha256,
  continuity_floor_sequence:p[0].continuity_floor_sequence,
  continuity_floor_sha256:p[0].continuity_floor_sha256,
  ledger_sequence:p[0].ledger_sequence,ledger_head_sha256:p[0].ledger_head_sha256,
  publication_digest_sha256:verified.publication_digest_sha256,
  receipt_a_id:verified.receipts[0].receipt_id,
  receipt_b_id:verified.receipts[1].receipt_id,
  receipt_a_sha256:sha(receipts[0]),receipt_b_sha256:sha(receipts[1]),
  observed_at:p.map(x=>x.observed_at).sort().at(-1),
  decision:'HOLD',publication:'DENY',release_approved:false
 };
 e.entry_sha256=entryHash(e);return e;
}
function verifyLedger(bytes,contexts,floor,latestContinuityPin,latestLedgerPin,
 latestPublicationDigest,now,spentReceiptIds=[],spentCheckpointHashes=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestContinuityPin)||
 !pin(latestLedgerPin)||!HEX.test(latestPublicationDigest||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentReceiptIds)||spentReceiptIds.some(x=>!HEX.test(x))||
 new Set(spentReceiptIds).size!==spentReceiptIds.length||
 !Array.isArray(spentCheckpointHashes)||spentCheckpointHashes.some(x=>!HEX.test(x))||
 new Set(spentCheckpointHashes).size!==spentCheckpointHashes.length)
 throw Error('Externally pinned nonzero continuity minimum and latest exact proof anchors required');
 let doc;
 try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed publication receipt continuity history');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.ledger-witness-publication-receipt-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized witness publication receipt continuity ledger');
 const ids=new Set(spentReceiptIds),proofs=new Set(),checkpoints=new Set(spentCheckpointHashes);
 let previous=null,previousTime=-1,previousWitnessEntries=[],last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.ledger-witness-publication-receipt-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','checkpoint_id','checkpoint_sha256','continuity_sha256',
    'continuity_head_sha256','continuity_floor_sha256','ledger_head_sha256',
    'publication_digest_sha256','receipt_a_id','receipt_b_id','receipt_a_sha256',
    'receipt_b_sha256'].some(k=>!HEX.test(e[k]||''))||
   ['continuity_sequence','continuity_floor_sequence','ledger_sequence']
    .some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.continuity_floor_sequence>e.continuity_sequence||
   !timestamp(e.observed_at)||e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken publication receipt continuity hash, sequence or HOLD boundary');
  if(e.receipt_a_id===e.receipt_b_id||
   ids.has(e.receipt_a_id)||ids.has(e.receipt_b_id)||
   proofs.has(e.receipt_a_sha256)||proofs.has(e.receipt_b_sha256)||
   checkpoints.has(e.checkpoint_sha256))
   throw Error('Replayed or externally spent publication receipt or checkpoint');
  if(!c||!Buffer.isBuffer(c.checkpointBytes)||
   sha(c.checkpointBytes)!==e.checkpoint_sha256||
   !Buffer.isBuffer(c.continuityBytes)||
   !Array.isArray(c.receipts)||c.receipts.length!==2||
   c.receipts.some(x=>!Buffer.isBuffer(x))||
   sha(c.receipts[0])!==e.receipt_a_sha256||
   sha(c.receipts[1])!==e.receipt_b_sha256||
   !c.floor||c.floor.sequence!==e.continuity_floor_sequence||
   c.floor.head!==e.continuity_floor_sha256||
   !c.externalContinuityPin||
   c.externalContinuityPin.sequence!==e.continuity_sequence||
   c.externalContinuityPin.head!==e.continuity_head_sha256||
   !c.latestLedgerPin||c.latestLedgerPin.sequence!==e.ledger_sequence||
   c.latestLedgerPin.head!==e.ledger_head_sha256||
   c.publicationDigest!==e.publication_digest_sha256||
   c.independentPublicationPin!==e.publication_digest_sha256)
   throw Error('Missing original signed publication evidence or historical external pins');
  let history;
  try{history=JSON.parse(c.continuityBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed original witness continuity history');}
  if(!Array.isArray(history)||
   history.length!==e.continuity_sequence||
   history.length<previousWitnessEntries.length||
   previousWitnessEntries.some((old,j)=>JSON.stringify(old)!==JSON.stringify(history[j])))
   throw Error('Historical witness continuity fork or rollback');
  // Caller evidence cannot override externally accumulated spent identifiers.
  const verified=verifyPublicationReceipts({
   ...c,now,spentReceiptIds:[...ids],
   independentPublicationPin:e.publication_digest_sha256
  });
  const a=verified.receipts;
  if(verified.checkpoint_sha256!==e.checkpoint_sha256||
   verified.continuity_sha256!==e.continuity_sha256||
   verified.continuity_sequence!==e.continuity_sequence||
   verified.continuity_head_sha256!==e.continuity_head_sha256||
   verified.publication_digest_sha256!==e.publication_digest_sha256||
   a[0].receipt_id!==e.receipt_a_id||
   a[1].receipt_id!==e.receipt_b_id)
   throw Error('Original signed publication receipts contradict continuity record');
  let original;
  try{original=c.receipts.map(x=>JSON.parse(x.toString('utf8')).payload);}
  catch{throw Error('Malformed signed receipt timestamp');}
  if(original[0].checkpoint_id!==e.checkpoint_id||
   original[1].checkpoint_id!==e.checkpoint_id||
   original[0].continuity_floor_sequence!==e.continuity_floor_sequence||
   original[1].continuity_floor_sequence!==e.continuity_floor_sequence||
   original[0].continuity_floor_sha256!==e.continuity_floor_sha256||
   original[1].continuity_floor_sha256!==e.continuity_floor_sha256||
   original[0].ledger_sequence!==e.ledger_sequence||
   original[1].ledger_sequence!==e.ledger_sequence||
   original[0].ledger_head_sha256!==e.ledger_head_sha256||
   original[1].ledger_head_sha256!==e.ledger_head_sha256||
   e.observed_at!==original.map(x=>x.observed_at).sort().at(-1))
   throw Error('Conflicting original publication receipt anchor or observation time');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Publication receipt chronology rollback');
  previous=e.entry_sha256;previousTime=observed;last=e;
  previousWitnessEntries=history;
  ids.add(e.receipt_a_id);ids.add(e.receipt_b_id);
  proofs.add(e.receipt_a_sha256);proofs.add(e.receipt_b_sha256);
  checkpoints.add(e.checkpoint_sha256);
 }
 if(doc.entries.length<floor.sequence||
  doc.entries[floor.sequence-1].entry_sha256!==floor.head)
  throw Error('Publication receipt continuity rollback or divergent external floor');
 if(last.continuity_sequence!==latestContinuityPin.sequence||
  last.continuity_head_sha256!==latestContinuityPin.head||
  last.ledger_sequence!==latestLedgerPin.sequence||
  last.ledger_head_sha256!==latestLedgerPin.head||
  last.publication_digest_sha256!==latestPublicationDigest)
  throw Error('Publication receipt continuity split-view versus external latest proof anchors');
 return Object.freeze({
  schema:'palaco.citadel.atelier.ledger-witness-publication-receipt-continuity-verification/1',
  result:'PINNED_WITNESS_PUBLICATION_RECEIPT_HISTORY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,
  receipt_count:ids.size-spentReceiptIds.length,
  continuity_sequence:last.continuity_sequence,
  continuity_head_sha256:last.continuity_head_sha256,
  ledger_sequence:last.ledger_sequence,ledger_head_sha256:last.ledger_head_sha256,
  publication_digest_sha256:last.publication_digest_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided anchors and proof do not establish actual independent publication, current revocation, secure time or durable custody'
 });
}
module.exports={entryFor,entryHash,verifyLedger};
