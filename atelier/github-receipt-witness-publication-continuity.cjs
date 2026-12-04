'use strict';
// v7.60 — append-only continuity of original two-signed v7.59 publication receipts.
// Re-verifies original v7.59 and upstream signatures. GO-13 HOLD/DENY; no publication.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyPublicationReceipts}=require('./github-receipt-witness-history-checkpoint-publication-receipts.cjs');
const HEX=/^[0-9a-f]{64}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','checkpoint_id',
 'checkpoint_sha256','witness_history_sha256','witness_history_sequence',
 'witness_history_head_sha256','witness_history_floor_sequence',
 'witness_history_floor_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','publication_digest_sha256',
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
 'TWO_SIGNED_RECEIPT_WITNESS_HISTORY_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY'||
 !Array.isArray(receipts)||receipts.length!==2||
 receipts.some(x=>!Buffer.isBuffer(x))||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Verified original double-signed witness-history receipts required');
 let p;
 try{p=receipts.map(x=>JSON.parse(x.toString('utf8')).payload);}
 catch{throw Error('Malformed original signed publication receipts');}
 const e={
  schema:'palaco.citadel.atelier.receipt-witness-publication-continuity-entry/1',
  sequence,previous_sha256:previous,checkpoint_id:p[0].checkpoint_id,
  checkpoint_sha256:verified.checkpoint_sha256,
  witness_history_sha256:verified.witness_history_sha256,
  witness_history_sequence:verified.witness_history_sequence,
  witness_history_head_sha256:verified.witness_history_head_sha256,
  witness_history_floor_sequence:p[0].witness_history_floor_sequence,
  witness_history_floor_sha256:p[0].witness_history_floor_sha256,
  receipt_history_sequence:p[0].receipt_history_sequence,
  receipt_history_head_sha256:p[0].receipt_history_head_sha256,
  publication_digest_sha256:verified.publication_digest_sha256,
  receipt_a_id:verified.receipts[0].receipt_id,
  receipt_b_id:verified.receipts[1].receipt_id,
  receipt_a_sha256:sha(receipts[0]),receipt_b_sha256:sha(receipts[1]),
  observed_at:p.map(x=>x.observed_at).sort().at(-1),
  decision:'HOLD',publication:'DENY',release_approved:false
 };
 e.entry_sha256=entryHash(e);return e;
}
function verifyLedger(bytes,contexts,floor,latestWitnessPin,latestReceiptPin,
 latestPublicationDigest,now,spentReceiptIds=[],spentCheckpointHashes=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestWitnessPin)||
 !pin(latestReceiptPin)||!HEX.test(latestPublicationDigest||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentReceiptIds)||spentReceiptIds.some(x=>!HEX.test(x))||
 new Set(spentReceiptIds).size!==spentReceiptIds.length||
 !Array.isArray(spentCheckpointHashes)||spentCheckpointHashes.some(x=>!HEX.test(x))||
 new Set(spentCheckpointHashes).size!==spentCheckpointHashes.length)
 throw Error('Nonzero external continuity floor, latest anchors and replay state required');
 let doc;
 try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed witness publication receipt continuity JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.receipt-witness-publication-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized witness publication receipt continuity');
 const ids=new Set(spentReceiptIds),proofs=new Set(),checkpoints=new Set(spentCheckpointHashes);
 let previous=null,previousTime=-1,previousWitnessRows=[],last;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.receipt-witness-publication-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','checkpoint_id','checkpoint_sha256','witness_history_sha256',
    'witness_history_head_sha256','witness_history_floor_sha256',
    'receipt_history_head_sha256','publication_digest_sha256',
    'receipt_a_id','receipt_b_id','receipt_a_sha256','receipt_b_sha256']
    .some(k=>!HEX.test(e[k]||''))||
   ['witness_history_sequence','witness_history_floor_sequence','receipt_history_sequence']
    .some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.witness_history_floor_sequence>e.witness_history_sequence||
   !timestamp(e.observed_at)||e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken witness receipt continuity sequence, hash or HOLD boundary');
  if(e.receipt_a_id===e.receipt_b_id||
   ids.has(e.receipt_a_id)||ids.has(e.receipt_b_id)||
   proofs.has(e.receipt_a_sha256)||proofs.has(e.receipt_b_sha256)||
   checkpoints.has(e.checkpoint_sha256))
   throw Error('Replayed or externally spent publication receipt or checkpoint');
  if(!c||!Buffer.isBuffer(c.checkpointBytes)||
   sha(c.checkpointBytes)!==e.checkpoint_sha256||
   !Buffer.isBuffer(c.witnessHistoryBytes)||
   sha(c.witnessHistoryBytes)!==e.witness_history_sha256||
   !Array.isArray(c.receipts)||c.receipts.length!==2||
   c.receipts.some(x=>!Buffer.isBuffer(x))||
   sha(c.receipts[0])!==e.receipt_a_sha256||
   sha(c.receipts[1])!==e.receipt_b_sha256||
   !c.floor||c.floor.sequence!==e.witness_history_floor_sequence||
   c.floor.head!==e.witness_history_floor_sha256||
   !c.externalWitnessHistoryPin||
   c.externalWitnessHistoryPin.sequence!==e.witness_history_sequence||
   c.externalWitnessHistoryPin.head!==e.witness_history_head_sha256||
   !c.latestReceiptPin||c.latestReceiptPin.sequence!==e.receipt_history_sequence||
   c.latestReceiptPin.head!==e.receipt_history_head_sha256||
   c.publicationDigest!==e.publication_digest_sha256||
   c.independentPublicationPin!==e.publication_digest_sha256)
   throw Error('Missing original signed publication evidence or exact historical pins');
  let rows;
  try{rows=JSON.parse(c.witnessHistoryBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed historical witness history');}
  if(!Array.isArray(rows)||rows.length!==e.witness_history_sequence||
   rows.length<previousWitnessRows.length||
   previousWitnessRows.some((old,j)=>JSON.stringify(old)!==JSON.stringify(rows[j])))
   throw Error('Historical witness prefix fork or rollback');
  // Force the cumulative replay registry and independently bound current receipt digest.
  const verified=verifyPublicationReceipts({
   ...c,now,spentReceiptIds:[...ids],
   independentPublicationPin:e.publication_digest_sha256
  });
  const a=verified.receipts;
  if(verified.checkpoint_sha256!==e.checkpoint_sha256||
   verified.witness_history_sha256!==e.witness_history_sha256||
   verified.witness_history_sequence!==e.witness_history_sequence||
   verified.witness_history_head_sha256!==e.witness_history_head_sha256||
   verified.publication_digest_sha256!==e.publication_digest_sha256||
   a[0].receipt_id!==e.receipt_a_id||a[1].receipt_id!==e.receipt_b_id)
   throw Error('Original signed publication receipts contradict continuity record');
  let original;
  try{original=c.receipts.map(x=>JSON.parse(x.toString('utf8')).payload);}
  catch{throw Error('Malformed original signed receipt timestamp');}
  if(original.some(x=>
   x.checkpoint_id!==e.checkpoint_id||
   x.witness_history_floor_sequence!==e.witness_history_floor_sequence||
   x.witness_history_floor_sha256!==e.witness_history_floor_sha256||
   x.receipt_history_sequence!==e.receipt_history_sequence||
   x.receipt_history_head_sha256!==e.receipt_history_head_sha256)||
   e.observed_at!==original.map(x=>x.observed_at).sort().at(-1))
   throw Error('Conflicting signed publication receipt anchors or observation time');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Publication receipt chronology rollback');
  previous=e.entry_sha256;previousTime=observed;last=e;previousWitnessRows=rows;
  ids.add(e.receipt_a_id);ids.add(e.receipt_b_id);
  proofs.add(e.receipt_a_sha256);proofs.add(e.receipt_b_sha256);
  checkpoints.add(e.checkpoint_sha256);
 }
 if(doc.entries.length<floor.sequence||
  doc.entries[floor.sequence-1].entry_sha256!==floor.head)
  throw Error('Publication receipt continuity rollback or divergent external floor');
 if(last.witness_history_sequence!==latestWitnessPin.sequence||
  last.witness_history_head_sha256!==latestWitnessPin.head||
  last.receipt_history_sequence!==latestReceiptPin.sequence||
  last.receipt_history_head_sha256!==latestReceiptPin.head||
  last.publication_digest_sha256!==latestPublicationDigest)
  throw Error('Publication receipt continuity split-view versus external latest proof anchors');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-witness-publication-continuity-verification/1',
  result:'PINNED_RECEIPT_WITNESS_PUBLICATION_HISTORY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,
  receipt_count:ids.size-spentReceiptIds.length,
  witness_history_sequence:last.witness_history_sequence,
  witness_history_head_sha256:last.witness_history_head_sha256,
  receipt_history_sequence:last.receipt_history_sequence,
  receipt_history_head_sha256:last.receipt_history_head_sha256,
  publication_digest_sha256:last.publication_digest_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided proof anchors and spent IDs do not prove independent external publication, live revocation or durable remote custody'
 });
}
module.exports={entryFor,entryHash,verifyLedger};
