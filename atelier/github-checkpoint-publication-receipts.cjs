'use strict';
// v7.47 — verify two independently signed receipts over the exact v7.46 checkpoint.
// Read-only proof verification; no real publication is performed or authorized.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyCheckpoint}=require('./github-checkpoint-attestation-witness-continuity-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-CHECKPOINT-PUBLICATION-RECEIPT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','receipt_id','checkpoint_id','checkpoint_sha256',
 'history_sha256','history_sequence','history_head_sha256','publication_digest_sha256',
 'custodian_id','custodian_spki_sha256','operator_domain','archive_operator_domain',
 'observed_at','action','decision','publication','release_approved','remote_custody_proven'];
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&
 JSON.stringify(Object.keys(obj).sort())===JSON.stringify([...keys].sort());
function timestamp(value){
 if(typeof value!=='string'||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(value)||
 !Number.isFinite(Date.parse(value))||new Date(value).toISOString().replace('.000Z','Z')!==value)
 throw Error('Invalid canonical signed receipt timestamp');
 return Date.parse(value);
}
function verifyPublicationReceipts(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
 throw Error('Missing publication receipt verification inputs');
 const {historyBytes,contexts,floor,attestationPin,lineagePin,checkpointPin,
  continuityPin,ledgerPin,now,checkpointBytes,checkpointTrust,externalHistoryPin,
  spentCheckpointIds=[],publicationDigest,receipts,trusts,spentReceiptIds=[],
  independentPublicationPin}=args;
 if(!Buffer.isBuffer(checkpointBytes)||!HEX.test(publicationDigest||'')||
  publicationDigest==='0'.repeat(64)||independentPublicationPin!==publicationDigest||
  !Array.isArray(receipts)||receipts.length!==2||
  !Array.isArray(trusts)||trusts.length!==2||
  !Array.isArray(spentReceiptIds)||spentReceiptIds.some(x=>!HEX.test(x))||
  new Set(spentReceiptIds).size!==spentReceiptIds.length||
  !Number.isSafeInteger(now)||now<0)
 throw Error('Two signed receipts and independent exact publication pin required');
 const checked=verifyCheckpoint(historyBytes,contexts,floor,attestationPin,lineagePin,
  checkpointPin,continuityPin,ledgerPin,now,checkpointBytes,checkpointTrust,
  externalHistoryPin,spentCheckpointIds);
 const checkpointTime=timestamp(JSON.parse(checkpointBytes.toString('utf8')).payload.observed_at);
 const historicKeys=new Set(),historicDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const field of ['witnessTrust','attesterTrust','checkpointTrust','previousRoot',
   'successorRoot','rosterWitness','independentWitness']){
   const t=x[field];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')historicKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')historicDomains.add(t.operatorDomain);
   }
  }
  for(const field of ['attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[field]))for(const child of x[field])walk(child);
 };
 for(const c of contexts)walk(c);
 const receiptIds=new Set(),custodianIds=new Set(),domains=new Set(),keys=new Set();
 const verified=[];
 for(let i=0;i<2;i++){
  const bytes=receipts[i],trust=trusts[i];
  if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>16000||
   !trust||!ID.test(trust.custodianId||'')||
   !ID.test(trust.operatorDomain||'')||
   !ID.test(trust.archiveOperatorDomain||'')||
   trust.operatorDomain===trust.archiveOperatorDomain||
   trust.status!=='ACTIVE'||!HEX.test(trust.spkiSha256||'')||
   trust.spkiSha256===checkpointTrust.spkiSha256||
   trust.operatorDomain===checkpointTrust.operatorDomain||
   domains.has(trust.operatorDomain)||keys.has(trust.spkiSha256)||
   custodianIds.has(trust.custodianId)||
   historicKeys.has(trust.spkiSha256)||historicDomains.has(trust.operatorDomain))
   throw Error('Missing distinct active independent receipt custodian');
  let envelope;
  try{envelope=JSON.parse(bytes.toString('utf8'));}
  catch{throw Error('Malformed publication receipt JSON');}
  if(!bytes.equals(canonical(envelope))||
   !exact(envelope,['payload','signature'])||!exact(envelope.payload,KEYS))
   throw Error('Noncanonical publication receipt');
  const p=envelope.payload;
  if(p.schema!=='palaco.citadel.atelier.checkpoint-publication-receipt/1'||
   !HEX.test(p.receipt_id||'')||receiptIds.has(p.receipt_id)||
   spentReceiptIds.includes(p.receipt_id)||
   p.checkpoint_id!==checked.checkpoint_id||
   p.checkpoint_sha256!==sha(checkpointBytes)||
   p.history_sha256!==checked.history_sha256||
   p.history_sequence!==checked.history_sequence||
   p.history_head_sha256!==checked.history_head_sha256||
   p.publication_digest_sha256!==publicationDigest||
   p.custodian_id!==trust.custodianId||
   p.custodian_spki_sha256!==trust.spkiSha256||
   p.operator_domain!==trust.operatorDomain||
   p.archive_operator_domain!==trust.archiveOperatorDomain||
   p.action!=='ACKNOWLEDGE_CHECKPOINT_PUBLICATION_EVIDENCE_FOR_REVIEW_ONLY'||
   p.decision!=='HOLD'||p.publication!=='DENY'||
   p.release_approved!==false||p.remote_custody_proven!==false)
   throw Error('Conflicting, replayed or unauthorized publication receipt');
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
   throw Error('Invalid publication receipt signature encoding');
  const signature=Buffer.from(envelope.signature,'base64url');
  if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
   !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
   throw Error('Invalid publication receipt Ed25519 signature');
  receiptIds.add(p.receipt_id);custodianIds.add(p.custodian_id);
  domains.add(trust.operatorDomain);keys.add(trust.spkiSha256);
  verified.push({receipt_id:p.receipt_id,receipt_sha256:sha(bytes),
   custodian_id:p.custodian_id,custodian_spki_sha256:p.custodian_spki_sha256});
 }
 return Object.freeze({
  schema:'palaco.citadel.atelier.checkpoint-publication-receipt-verification/1',
  result:'TWO_SIGNED_PUBLICATION_RECEIPTS_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_sha256:sha(checkpointBytes),history_sha256:checked.history_sha256,
  history_sequence:checked.history_sequence,history_head_sha256:checked.history_head_sha256,
  publication_digest_sha256:publicationDigest,receipt_count:2,receipts:verified,
  decision:'HOLD',publication:'DENY',release_approved:false,
  root_activated:false,transfer_performed:false,evidence_usable:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Signatures and declared domains checked only: actual publication, organizational independence, live revocation, secure time and independent durable custody are unproven'
 });
}
module.exports={verifyPublicationReceipts,DOMAIN};
