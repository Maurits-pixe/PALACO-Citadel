'use strict';
// v7.55 — independent Ed25519 checkpoint of exact v7.54 signed receipt history.
// Verification-only; GO-13 HOLD/DENY. No transfer or external publication.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLedger}=require('./github-ledger-witness-publication-receipt-continuity.cjs');
const DOMAIN='PALACO-CITADEL-WITNESS-PUBLICATION-RECEIPT-CONTINUITY-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','checkpoint_id','signer_id','receipt_history_sha256',
 'receipt_history_sequence','receipt_history_head_sha256',
 'receipt_history_floor_sequence','receipt_history_floor_sha256',
 'continuity_sequence','continuity_head_sha256','ledger_sequence',
 'ledger_head_sha256','publication_digest_sha256','receipt_count','observed_at',
 'action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function verifyReceiptContinuityCheckpoint(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing receipt continuity checkpoint inputs');
 const {receiptHistoryBytes,contexts,floor,latestContinuityPin,latestLedgerPin,
  latestPublicationDigest,now,checkpointBytes,checkpointTrust,externalReceiptHistoryPin,
  spentCheckpointIds=[],spentReceiptIds=[],spentCheckpointHashes=[]}=args;
 if(!Buffer.isBuffer(receiptHistoryBytes)||!Buffer.isBuffer(checkpointBytes)||
  checkpointBytes.length<1||checkpointBytes.length>16000||
  !Array.isArray(contexts)||!pin(floor)||!pin(latestContinuityPin)||
  !pin(latestLedgerPin)||!pin(externalReceiptHistoryPin)||
  !HEX.test(latestPublicationDigest||'')||!Number.isSafeInteger(now)||now<0||
  !checkpointTrust||!ID.test(checkpointTrust.signerId||'')||
  !ID.test(checkpointTrust.operatorDomain||'')||
  !ID.test(checkpointTrust.archiveOperatorDomain||'')||
  checkpointTrust.operatorDomain===checkpointTrust.archiveOperatorDomain||
  checkpointTrust.status!=='ACTIVE'||!HEX.test(checkpointTrust.spkiSha256||'')||
  !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
  new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
  throw Error('Missing exact external proof pins or distinct active checkpoint signer');
 // Recheck every original Ed25519 receipt, checkpoint and upstream signed witness.
 const checked=verifyLedger(receiptHistoryBytes,contexts,floor,latestContinuityPin,
  latestLedgerPin,latestPublicationDigest,now,spentReceiptIds,spentCheckpointHashes);
 if(checked.sequence!==externalReceiptHistoryPin.sequence||
  checked.head!==externalReceiptHistoryPin.head)
  throw Error('Receipt continuity split-view versus independent external exact head');
 const historicKeys=new Set(),historicDomains=new Set();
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
  for(const name of ['contexts','attestationContexts','lineageContexts',
   'successionContexts','continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const child of x[name])walk(child);
 };
 for(const c of contexts)walk(c);
 if(historicKeys.has(checkpointTrust.spkiSha256)||
  historicDomains.has(checkpointTrust.operatorDomain))
  throw Error('Independent checkpoint signer overlaps earlier witness or custodian');
 let env;
 try{env=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed publication receipt continuity checkpoint');}
 if(!checkpointBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical publication receipt continuity checkpoint');
 const p=env.payload;
 if(p.schema!=='palaco.citadel.atelier.witness-publication-receipt-continuity-checkpoint/1'||
  !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
  p.signer_id!==checkpointTrust.signerId||
  p.receipt_history_sha256!==sha(receiptHistoryBytes)||
  p.receipt_history_sequence!==checked.sequence||
  p.receipt_history_head_sha256!==checked.head||
  p.receipt_history_floor_sequence!==floor.sequence||
  p.receipt_history_floor_sha256!==floor.head||
  p.continuity_sequence!==checked.continuity_sequence||
  p.continuity_head_sha256!==checked.continuity_head_sha256||
  p.ledger_sequence!==checked.ledger_sequence||
  p.ledger_head_sha256!==checked.ledger_head_sha256||
  p.publication_digest_sha256!==checked.publication_digest_sha256||
  p.receipt_count!==checked.receipt_count||
  p.action!=='ACKNOWLEDGE_PINNED_WITNESS_PUBLICATION_RECEIPTS_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Signed receipt continuity checkpoint binding, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(p.observed_at)||
  !Number.isFinite(Date.parse(p.observed_at))||
  new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
  Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
  throw Error('Stale, future or noncanonical signed receipt continuity checkpoint time');
 let key;
 try{
  key=crypto.createPublicKey(checkpointTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==checkpointTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted receipt continuity checkpoint key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid receipt continuity checkpoint signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid receipt continuity checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.witness-publication-receipt-continuity-checkpoint-verification/1',
  result:'PINNED_WITNESS_PUBLICATION_RECEIPT_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_id:p.checkpoint_id,receipt_history_sha256:sha(receiptHistoryBytes),
  receipt_history_sequence:checked.sequence,receipt_history_head_sha256:checked.head,
  receipt_count:checked.receipt_count,
  continuity_sequence:checked.continuity_sequence,
  continuity_head_sha256:checked.continuity_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided independent trust and external pins do not prove actual off-site custody, secure time or current revocation'
 });
}
module.exports={verifyReceiptContinuityCheckpoint,DOMAIN};
