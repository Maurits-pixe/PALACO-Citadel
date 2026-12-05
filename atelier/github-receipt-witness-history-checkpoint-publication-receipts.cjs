'use strict';
// v7.59 — separately signed receipts over the exact v7.58 witness-history checkpoint.
// Review-only; no publication is performed and GO-13 remains HOLD/DENY.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitnessContinuityCheckpoint}=require('./github-receipt-checkpoint-witness-continuity-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-RECEIPT-WITNESS-HISTORY-CHECKPOINT-PUBLICATION-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','receipt_id','checkpoint_id','checkpoint_sha256',
 'witness_history_sha256','witness_history_sequence','witness_history_head_sha256',
 'witness_history_floor_sequence','witness_history_floor_sha256',
 'receipt_history_sequence','receipt_history_head_sha256',
 'publication_digest_sha256','custodian_id','custodian_spki_sha256',
 'operator_domain','archive_operator_domain','observed_at','action',
 'decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function timestamp(x){
 if(typeof x!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)||
  !Number.isFinite(Date.parse(x))||
  new Date(x).toISOString().replace('.000Z','Z')!==x)
  throw Error('Invalid canonical signed receipt timestamp');
 return Date.parse(x);
}
function verifyPublicationReceipts(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing publication receipt verification inputs');
 const {checkpointBytes,checkpointTrust,contexts,now,receipts,trusts,
  publicationDigest,independentPublicationPin,spentReceiptIds=[]}=args;
 if(!Buffer.isBuffer(checkpointBytes)||!Array.isArray(receipts)||receipts.length!==2||
  !Array.isArray(trusts)||trusts.length!==2||
  !HEX.test(publicationDigest||'')||publicationDigest==='0'.repeat(64)||
  independentPublicationPin!==publicationDigest||
  !Array.isArray(spentReceiptIds)||spentReceiptIds.some(x=>!HEX.test(x))||
  new Set(spentReceiptIds).size!==spentReceiptIds.length||
  !Number.isSafeInteger(now)||now<0)
  throw Error('Two signed receipts and independent exact publication digest pin required');
 // Fully reverify original v7.58 and all lower signed proofs.
 const checked=verifyWitnessContinuityCheckpoint({
  witnessHistoryBytes:args.witnessHistoryBytes,contexts,floor:args.floor,
  latestReceiptPin:args.latestReceiptPin,
  latestContinuityPin:args.latestContinuityPin,
  latestLedgerPin:args.latestLedgerPin,
  latestPublicationDigest:args.latestPublicationDigest,now,
  checkpointBytes,checkpointTrust,
  externalWitnessHistoryPin:args.externalWitnessHistoryPin,
  spentCheckpointIds:args.spentCheckpointIds||[],
  spentObservationIds:args.spentObservationIds||[]
 });
 const checkpointPayload=JSON.parse(checkpointBytes.toString('utf8')).payload;
 const checkpointTime=timestamp(checkpointPayload.observed_at);
 const historicKeys=new Set([checkpointTrust.spkiSha256]);
 const historicDomains=new Set([checkpointTrust.operatorDomain]);
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['witnessTrust','attesterTrust','checkpointTrust','signerTrust',
   'previousRoot','successorRoot','rosterWitness','independentWitness']){
   const t=x[name];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')historicKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')historicDomains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const c of x[name])walk(c);
 };
 for(const c of contexts)walk(c);
 const receiptIds=new Set(),receiptDigests=new Set();
 const custodianIds=new Set(),keys=new Set(),domains=new Set(),results=[];
 for(let i=0;i<2;i++){
  const bytes=receipts[i],trust=trusts[i];
  if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>16000||
   !trust||!ID.test(trust.custodianId||'')||
   !ID.test(trust.operatorDomain||'')||!ID.test(trust.archiveOperatorDomain||'')||
   trust.operatorDomain===trust.archiveOperatorDomain||
   trust.status!=='ACTIVE'||!HEX.test(trust.spkiSha256||'')||
   historicKeys.has(trust.spkiSha256)||historicDomains.has(trust.operatorDomain)||
   keys.has(trust.spkiSha256)||domains.has(trust.operatorDomain)||
   custodianIds.has(trust.custodianId))
   throw Error('Receipt custodian independence or active trust boundary violation');
  let envelope;
  try{envelope=JSON.parse(bytes.toString('utf8'));}
  catch{throw Error('Malformed publication receipt envelope');}
  if(!bytes.equals(canonical(envelope))||
   !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
   throw Error('Noncanonical publication receipt');
  const p=envelope.payload,receiptDigest=sha(bytes);
  if(p.schema!=='palaco.citadel.atelier.receipt-witness-history-checkpoint-publication/1'||
   !HEX.test(p.receipt_id||'')||receiptIds.has(p.receipt_id)||
   receiptDigests.has(receiptDigest)||spentReceiptIds.includes(p.receipt_id)||
   p.checkpoint_id!==checked.checkpoint_id||
   p.checkpoint_sha256!==sha(checkpointBytes)||
   p.witness_history_sha256!==checked.witness_history_sha256||
   p.witness_history_sequence!==checked.witness_history_sequence||
   p.witness_history_head_sha256!==checked.witness_history_head_sha256||
   p.witness_history_floor_sequence!==args.floor.sequence||
   p.witness_history_floor_sha256!==args.floor.head||
   p.receipt_history_sequence!==checked.receipt_history_sequence||
   p.receipt_history_head_sha256!==checked.receipt_history_head_sha256||
   p.publication_digest_sha256!==publicationDigest||
   p.custodian_id!==trust.custodianId||
   p.custodian_spki_sha256!==trust.spkiSha256||
   p.operator_domain!==trust.operatorDomain||
   p.archive_operator_domain!==trust.archiveOperatorDomain||
   p.action!=='ACKNOWLEDGE_PINNED_WITNESS_HISTORY_CHECKPOINT_FOR_REVIEW_ONLY'||
   p.decision!=='HOLD'||p.publication!=='DENY'||
   p.release_approved!==false||p.remote_custody_proven!==false)
   throw Error('Publication receipt replay, conflicting exact proof or unauthorized GO');
  const observed=timestamp(p.observed_at);
  if(observed<checkpointTime||observed>now||now-observed>86400000)
   throw Error('Stale, future or pre-checkpoint publication receipt');
  let key;
  try{
   key=crypto.createPublicKey(trust.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||
    sha(key.export({format:'der',type:'spki'}))!==trust.spkiSha256)
    throw Error('SPKI pin mismatch');
  }catch(e){throw Error('Untrusted publication custodian key: '+e.message);}
  if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
   throw Error('Invalid receipt signature encoding');
  const signature=Buffer.from(envelope.signature,'base64url');
  if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
   !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
   throw Error('Invalid publication receipt Ed25519 signature');
  receiptIds.add(p.receipt_id);receiptDigests.add(receiptDigest);
  custodianIds.add(trust.custodianId);keys.add(trust.spkiSha256);
  domains.add(trust.operatorDomain);
  results.push(Object.freeze({receipt_id:p.receipt_id,receipt_sha256:receiptDigest,
   custodian_id:p.custodian_id,custodian_spki_sha256:p.custodian_spki_sha256}));
 }
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-witness-history-checkpoint-publication-verification/1',
  result:'TWO_SIGNED_RECEIPT_WITNESS_HISTORY_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_sha256:sha(checkpointBytes),
  witness_history_sha256:checked.witness_history_sha256,
  witness_history_sequence:checked.witness_history_sequence,
  witness_history_head_sha256:checked.witness_history_head_sha256,
  publication_digest_sha256:publicationDigest,receipt_count:2,
  receipts:Object.freeze(results),
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Two signed receipts do not prove independent organizations, durable public publication, secure time or current revocation'
 });
}
module.exports={verifyPublicationReceipts,DOMAIN};
