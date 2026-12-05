'use strict';
// v7.50 — separately signed Ed25519 witness for exact original v7.49 ledger checkpoint.
// Read-only re-verification of all original receipts and upstream attestations.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyReceiptLedgerCheckpoint}=require('./github-receipt-ledger-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-RECEIPT-LEDGER-CHECKPOINT-WITNESS-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','observation_id','witness_id','checkpoint_id',
 'checkpoint_sha256','ledger_sha256','ledger_sequence','ledger_head_sha256',
 'ledger_floor_sequence','ledger_floor_sha256','history_sequence',
 'history_head_sha256','publication_digest_sha256','receipt_count',
 'observed_at','action','decision','publication','release_approved',
 'remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function timestamp(x){
 if(typeof x!=='string'||
 !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(x)||
 !Number.isFinite(Date.parse(x))||
 new Date(x).toISOString().replace('.000Z','Z')!==x)
 throw Error('Invalid canonical witness timestamp');
 return Date.parse(x);
}
function verifyLedgerCheckpointWitness(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing checkpoint witness verification inputs');
 const {ledgerBytes,contexts,floor,latestHistoryPin,latestPublicationDigest,now,
  checkpointBytes,signerTrust,externalLedgerPin,spentCheckpointIds=[],
  spentReceiptIds=[],spentCheckpointHashes=[],witnessBytes,witnessTrust,
  spentObservationIds=[]}=args;
 if(!Buffer.isBuffer(witnessBytes)||witnessBytes.length<1||witnessBytes.length>16000||
  !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
  !ID.test(witnessTrust.operatorDomain||'')||
  !ID.test(witnessTrust.archiveOperatorDomain||'')||
  witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
  witnessTrust.status!=='ACTIVE'||!HEX.test(witnessTrust.spkiSha256||'')||
  !Array.isArray(spentObservationIds)||
  spentObservationIds.some(x=>!HEX.test(x))||
  new Set(spentObservationIds).size!==spentObservationIds.length)
  throw Error('Missing externally pinned active and independently identified witness');
 // Original signed checkpoint + v7.48/v7.47/v7.46/v7.45 proof re-verification.
 const checked=verifyReceiptLedgerCheckpoint({
  ledgerBytes,contexts,floor,latestHistoryPin,latestPublicationDigest,now,
  checkpointBytes,signerTrust,externalLedgerPin,spentCheckpointIds,
  spentReceiptIds,spentCheckpointHashes
 });
 if(witnessTrust.spkiSha256===signerTrust.spkiSha256||
  witnessTrust.operatorDomain===signerTrust.operatorDomain)
  throw Error('Witness overlaps checkpoint signer');
 // Traverse original attestation and custodian trust records, not only immediate signer.
 const usedKeys=new Set(),usedDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['witnessTrust','attesterTrust','checkpointTrust','previousRoot',
   'successorRoot','rosterWitness','independentWitness','signerTrust']){
   const t=x[name];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')usedKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')usedDomains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts',
   'successionContexts','continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const child of x[name])walk(child);
 };
 for(const c of contexts)walk(c);
 if(usedKeys.has(witnessTrust.spkiSha256)||
  usedDomains.has(witnessTrust.operatorDomain))
  throw Error('Checkpoint witness overlaps historical receipt signer or operator');
 let envelope;
 try{envelope=JSON.parse(witnessBytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint witness envelope');}
 if(!witnessBytes.equals(canonical(envelope))||
  !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
  throw Error('Noncanonical checkpoint witness envelope');
 const p=envelope.payload,cp=JSON.parse(checkpointBytes.toString('utf8')).payload;
 if(p.schema!=='palaco.citadel.atelier.receipt-ledger-checkpoint-witness/1'||
  !HEX.test(p.observation_id||'')||spentObservationIds.includes(p.observation_id)||
  p.witness_id!==witnessTrust.witnessId||
  p.checkpoint_id!==checked.checkpoint_id||
  p.checkpoint_sha256!==sha(checkpointBytes)||
  p.ledger_sha256!==checked.ledger_sha256||
  p.ledger_sequence!==checked.ledger_sequence||
  p.ledger_head_sha256!==checked.ledger_head_sha256||
  p.ledger_floor_sequence!==floor.sequence||
  p.ledger_floor_sha256!==floor.head||
  p.history_sequence!==latestHistoryPin.sequence||
  p.history_head_sha256!==latestHistoryPin.head||
  p.publication_digest_sha256!==latestPublicationDigest||
  p.receipt_count!==checked.receipt_count||
  p.action!=='ACKNOWLEDGE_PINNED_RECEIPT_LEDGER_CHECKPOINT_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Checkpoint witness split-view, replay or forged GO');
 const observed=timestamp(p.observed_at),checkpointTime=timestamp(cp.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed<checkpointTime||
  observed>now||now-observed>86400000)
  throw Error('Stale, future or pre-checkpoint witness');
 let key;
 try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted checkpoint witness key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
  throw Error('Invalid checkpoint witness signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid checkpoint witness Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-ledger-checkpoint-witness-verification/1',
  result:'PINNED_RECEIPT_LEDGER_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  checkpoint_sha256:sha(checkpointBytes),ledger_sha256:checked.ledger_sha256,
  ledger_sequence:checked.ledger_sequence,
  ledger_head_sha256:checked.ledger_head_sha256,
  receipt_count:checked.receipt_count,
  root_activated:false,transfer_performed:false,evidence_usable:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,
  limitation:'Caller-provided witness trust, pins and replay registry do not prove independent custody or live revocation'
 });
}
module.exports={verifyLedgerCheckpointWitness,DOMAIN};
