'use strict';
// v7.48 — append-only continuity of v7.47 dual-signed publication receipt pairs.
// Read-only. Historical receipts, checkpoints, and underlying attestations reverified.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyPublicationReceipts}=require('./github-checkpoint-publication-receipts.cjs');
const HEX=/^[0-9a-f]{64}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256',
 'checkpoint_sha256','history_sha256','history_sequence','history_head_sha256',
 'publication_digest_sha256','receipt_a_sha256','receipt_b_sha256',
 'receipt_a_id','receipt_b_id','observed_at','decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,receipts,sequence,previous){
 if(!verified||verified.result!=='TWO_SIGNED_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY'||
 !Array.isArray(receipts)||receipts.length!==2||
 receipts.some(x=>!Buffer.isBuffer(x))||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Two original signed receipts and previous continuity hash required');
 const observations=receipts.map(x=>JSON.parse(x.toString('utf8')).payload.observed_at);
 const e={schema:'palaco.citadel.atelier.checkpoint-publication-receipt-continuity-entry/1',
 sequence,previous_sha256:previous,checkpoint_sha256:verified.checkpoint_sha256,
 history_sha256:verified.history_sha256,history_sequence:verified.history_sequence,
 history_head_sha256:verified.history_head_sha256,
 publication_digest_sha256:verified.publication_digest_sha256,
 receipt_a_sha256:sha(receipts[0]),receipt_b_sha256:sha(receipts[1]),
 receipt_a_id:verified.receipts[0].receipt_id,receipt_b_id:verified.receipts[1].receipt_id,
 observed_at:observations.slice().sort().at(-1),
 decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyLedger(bytes,contexts,floor,latestHistoryPin,latestPublicationDigest,
 now,spentReceiptIds=[],spentCheckpointHashes=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestHistoryPin)||
 !HEX.test(latestPublicationDigest||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spentReceiptIds)||spentReceiptIds.some(x=>!HEX.test(x))||
 new Set(spentReceiptIds).size!==spentReceiptIds.length||
 !Array.isArray(spentCheckpointHashes)||spentCheckpointHashes.some(x=>!HEX.test(x))||
 new Set(spentCheckpointHashes).size!==spentCheckpointHashes.length)
 throw Error('External continuity floor, latest history and publication pins required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed publication receipt continuity ledger');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.checkpoint-publication-receipt-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized publication receipt continuity ledger');
 const receiptIds=new Set(spentReceiptIds),checkpointHashes=new Set(spentCheckpointHashes);
 const receiptHashes=new Set(),seenHistory=new Map();
 let previous=null,previousTime=-1,previousHistoryEntries=[],last;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.checkpoint-publication-receipt-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','checkpoint_sha256','history_sha256','history_head_sha256',
    'publication_digest_sha256','receipt_a_sha256','receipt_b_sha256',
    'receipt_a_id','receipt_b_id'].some(k=>!HEX.test(e[k]||''))||
   !Number.isSafeInteger(e.history_sequence)||e.history_sequence<1||
   e.entry_sha256!==entryHash(e)||e.decision!=='HOLD'||
   e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Broken publication receipt continuity hash, sequence or HOLD boundary');
  if(e.receipt_a_id===e.receipt_b_id||
   receiptIds.has(e.receipt_a_id)||receiptIds.has(e.receipt_b_id)||
   receiptHashes.has(e.receipt_a_sha256)||receiptHashes.has(e.receipt_b_sha256)||
   checkpointHashes.has(e.checkpoint_sha256))
   throw Error('Replayed receipt, original envelope or checkpoint publication');
  if(!c||!Array.isArray(c.receipts)||c.receipts.length!==2||
   c.receipts.some(x=>!Buffer.isBuffer(x))||
   sha(c.receipts[0])!==e.receipt_a_sha256||
   sha(c.receipts[1])!==e.receipt_b_sha256||
   !Buffer.isBuffer(c.historyBytes))
   throw Error('Missing exact original publication receipt or history bytes');
  let history;try{history=JSON.parse(c.historyBytes.toString('utf8'));}
  catch{throw Error('Malformed historic witness continuity bytes');}
  if(!Array.isArray(history.entries)||
   history.entries.length<previousHistoryEntries.length||
   previousHistoryEntries.some((old,j)=>JSON.stringify(old)!==JSON.stringify(history.entries[j])))
   throw Error('Historical witness continuity fork or rollback');
  const result=verifyPublicationReceipts({...c,now,
   spentReceiptIds:[...receiptIds],independentPublicationPin:c.publicationDigest});
  if(result.checkpoint_sha256!==e.checkpoint_sha256||
   result.history_sha256!==e.history_sha256||
   result.history_sequence!==e.history_sequence||
   result.history_head_sha256!==e.history_head_sha256||
   result.publication_digest_sha256!==e.publication_digest_sha256||
   result.receipts[0].receipt_id!==e.receipt_a_id||
   result.receipts[1].receipt_id!==e.receipt_b_id)
   throw Error('Signed original publication receipts contradict continuity ledger');
  const times=c.receipts.map(x=>JSON.parse(x.toString('utf8')).payload.observed_at);
  const observed=Date.parse(e.observed_at);
  if(e.observed_at!==times.slice().sort().at(-1)||!Number.isFinite(observed)||
   observed<previousTime)throw Error('Publication receipt chronology rollback');
  const historyKey=e.history_sequence+':'+e.history_head_sha256;
  if(seenHistory.has(e.history_sequence)&&seenHistory.get(e.history_sequence)!==e.history_head_sha256)
   throw Error('Split-view on identical historical witness sequence');
  seenHistory.set(e.history_sequence,e.history_head_sha256);
  receiptIds.add(e.receipt_a_id);receiptIds.add(e.receipt_b_id);
  receiptHashes.add(e.receipt_a_sha256);receiptHashes.add(e.receipt_b_sha256);
  checkpointHashes.add(e.checkpoint_sha256);
  previousHistoryEntries=history.entries;previousTime=observed;previous=e.entry_sha256;last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Publication receipt continuity rollback or divergent external floor');
 if(last.history_sequence!==latestHistoryPin.sequence||
 last.history_head_sha256!==latestHistoryPin.head||
 last.publication_digest_sha256!==latestPublicationDigest)
 throw Error('Publication receipt continuity split-view versus external latest pins');
 return Object.freeze({schema:'palaco.citadel.atelier.checkpoint-publication-receipt-continuity-verification/1',
  result:'PINNED_PUBLICATION_RECEIPT_HISTORY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,receipt_count:receiptIds.size-spentReceiptIds.length,
  history_sequence:last.history_sequence,history_head_sha256:last.history_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'No proof of real external publication, independent operations, secure time, current revocation or durable remote custody'});
}
module.exports={entryFor,entryHash,verifyLedger};
