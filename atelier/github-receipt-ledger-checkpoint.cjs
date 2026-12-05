'use strict';
// v7.49: independently signed review-only checkpoint of exact v7.48 receipt ledger.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLedger}=require('./github-checkpoint-publication-receipt-continuity.cjs');
const DOMAIN='PALACO-CITADEL-RECEIPT-LEDGER-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','checkpoint_id','signer_id','ledger_sha256','ledger_sequence',
 'ledger_head_sha256','ledger_floor_sequence','ledger_floor_sha256',
 'history_sequence','history_head_sha256','publication_digest_sha256',
 'receipt_count','observed_at','action','decision','publication',
 'release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function verifyReceiptLedgerCheckpoint(args){
 if(!args||typeof args!=='object'||Array.isArray(args))throw Error('Missing checkpoint inputs');
 const {ledgerBytes,contexts,floor,latestHistoryPin,latestPublicationDigest,now,
  checkpointBytes,signerTrust,externalLedgerPin,spentCheckpointIds=[],
  spentReceiptIds=[],spentCheckpointHashes=[]}=args;
 if(!Buffer.isBuffer(ledgerBytes)||!Buffer.isBuffer(checkpointBytes)||
  checkpointBytes.length<1||checkpointBytes.length>16000||
  !pin(floor)||!pin(latestHistoryPin)||!pin(externalLedgerPin)||
  !HEX.test(latestPublicationDigest||'')||
  !Number.isSafeInteger(now)||now<0||
  !signerTrust||!ID.test(signerTrust.signerId||'')||
  !ID.test(signerTrust.operatorDomain||'')||
  !ID.test(signerTrust.archiveOperatorDomain||'')||
  signerTrust.operatorDomain===signerTrust.archiveOperatorDomain||
  signerTrust.status!=='ACTIVE'||!HEX.test(signerTrust.spkiSha256||'')||
  !Array.isArray(spentCheckpointIds)||
  spentCheckpointIds.some(x=>!HEX.test(x))||
  new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
  throw Error('Externally pinned ledger and distinct active checkpoint signer required');
 // Fully reverify original receipts, checkpoint signatures, upstream history and floor.
 const verified=verifyLedger(ledgerBytes,contexts,floor,latestHistoryPin,
  latestPublicationDigest,now,spentReceiptIds,spentCheckpointHashes);
 if(verified.sequence!==externalLedgerPin.sequence||
  verified.head!==externalLedgerPin.head)
  throw Error('Receipt ledger checkpoint split-view versus independent ledger head');
 const keys=new Set(),domains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const key of ['witnessTrust','attesterTrust','checkpointTrust','previousRoot',
   'successorRoot','rosterWitness','independentWitness','signerTrust']){
   const t=x[key];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')keys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')domains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const key of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[key]))for(const nested of x[key])walk(nested);
 };
 for(const c of contexts)walk(c);
 if(keys.has(signerTrust.spkiSha256)||domains.has(signerTrust.operatorDomain))
  throw Error('Receipt ledger signer overlaps historic receipt or attestation operator');
 let envelope;
 try{envelope=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed receipt ledger checkpoint');}
 if(!checkpointBytes.equals(canonical(envelope))||
  !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
  throw Error('Noncanonical receipt ledger checkpoint');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.receipt-ledger-checkpoint/1'||
  !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
  p.signer_id!==signerTrust.signerId||
  p.ledger_sha256!==sha(ledgerBytes)||
  p.ledger_sequence!==verified.sequence||p.ledger_head_sha256!==verified.head||
  p.ledger_floor_sequence!==floor.sequence||p.ledger_floor_sha256!==floor.head||
  p.history_sequence!==verified.history_sequence||
  p.history_head_sha256!==verified.history_head_sha256||
  p.publication_digest_sha256!==latestPublicationDigest||
  p.receipt_count!==verified.receipt_count||
  p.action!=='ACKNOWLEDGE_PINNED_RECEIPT_LEDGER_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Signed receipt ledger checkpoint binding, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(p.observed_at)||
  !Number.isFinite(Date.parse(p.observed_at))||
  new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
  Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
  throw Error('Stale, future or noncanonical signed ledger checkpoint time');
 let key;
 try{
  key=crypto.createPublicKey(signerTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==signerTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted ledger checkpoint signer: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
  throw Error('Invalid ledger checkpoint signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid receipt ledger checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-ledger-checkpoint-verification/1',
  result:'PINNED_RECEIPT_LEDGER_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  ledger_sha256:sha(ledgerBytes),ledger_sequence:verified.sequence,
  ledger_head_sha256:verified.head,checkpoint_id:p.checkpoint_id,
  receipt_count:verified.receipt_count,
  root_activated:false,transfer_performed:false,evidence_usable:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,
  limitation:'Caller-provided external pins and trust do not prove actual independent custody, live revocation or secure time'
 });
}
module.exports={verifyReceiptLedgerCheckpoint,DOMAIN};
