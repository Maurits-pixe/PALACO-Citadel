'use strict';
// v7.56 — independent Ed25519 witness for the exact original v7.55 checkpoint.
// Read-only re-verification of original receipt history and all lower signed proofs.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyReceiptContinuityCheckpoint}=require('./github-witness-publication-receipt-continuity-checkpoint.cjs');
const DOMAIN='PALACO-CITADEL-RECEIPT-CONTINUITY-CHECKPOINT-WITNESS-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','observation_id','witness_id','checkpoint_id',
 'checkpoint_sha256','receipt_history_sha256','receipt_history_sequence',
 'receipt_history_head_sha256','receipt_history_floor_sequence',
 'receipt_history_floor_sha256','continuity_sequence','continuity_head_sha256',
 'ledger_sequence','ledger_head_sha256','publication_digest_sha256','receipt_count',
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
function verifyReceiptContinuityCheckpointWitness(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing receipt continuity checkpoint witness inputs');
 const {checkpointBytes,checkpointTrust,contexts,now,witnessBytes,witnessTrust,
  spentObservationIds=[]}=args;
 if(!Buffer.isBuffer(witnessBytes)||witnessBytes.length<1||witnessBytes.length>16000||
  !Array.isArray(contexts)||
  !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
  !ID.test(witnessTrust.operatorDomain||'')||
  !ID.test(witnessTrust.archiveOperatorDomain||'')||
  witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
  witnessTrust.status!=='ACTIVE'||!HEX.test(witnessTrust.spkiSha256||'')||
  !Array.isArray(spentObservationIds)||
  spentObservationIds.some(x=>!HEX.test(x))||
  new Set(spentObservationIds).size!==spentObservationIds.length)
  throw Error('Missing distinct active independently pinned checkpoint witness');
 // Original signed checkpoint and original v7.54..v7.45 evidence MUST pass.
 const verified=verifyReceiptContinuityCheckpoint({
  receiptHistoryBytes:args.receiptHistoryBytes,contexts,floor:args.floor,
  latestContinuityPin:args.latestContinuityPin,
  latestLedgerPin:args.latestLedgerPin,
  latestPublicationDigest:args.latestPublicationDigest,now,
  checkpointBytes,checkpointTrust,
  externalReceiptHistoryPin:args.externalReceiptHistoryPin,
  spentCheckpointIds:args.spentCheckpointIds||[],
  spentReceiptIds:args.spentReceiptIds||[],
  spentCheckpointHashes:args.spentCheckpointHashes||[]
 });
 if(witnessTrust.spkiSha256===checkpointTrust.spkiSha256||
  witnessTrust.operatorDomain===checkpointTrust.operatorDomain)
  throw Error('Witness overlaps checkpoint signer');
 const historicalKeys=new Set(),historicalDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['witnessTrust','attesterTrust','checkpointTrust','signerTrust',
   'previousRoot','successorRoot','rosterWitness','independentWitness']){
   const t=x[name];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')historicalKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')historicalDomains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts',
   'successionContexts','continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const c of x[name])walk(c);
 };
 for(const c of contexts)walk(c);
 if(historicalKeys.has(witnessTrust.spkiSha256)||
  historicalDomains.has(witnessTrust.operatorDomain))
  throw Error('Witness overlaps historical custodian or attestation signer');
 let env;
 try{env=JSON.parse(witnessBytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint witness envelope');}
 if(!witnessBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical checkpoint witness envelope');
 const p=env.payload,checkpoint=JSON.parse(checkpointBytes.toString('utf8')).payload;
 if(p.schema!=='palaco.citadel.atelier.receipt-continuity-checkpoint-witness/1'||
  !HEX.test(p.observation_id||'')||spentObservationIds.includes(p.observation_id)||
  p.witness_id!==witnessTrust.witnessId||
  p.checkpoint_id!==verified.checkpoint_id||
  p.checkpoint_sha256!==sha(checkpointBytes)||
  p.receipt_history_sha256!==verified.receipt_history_sha256||
  p.receipt_history_sequence!==verified.receipt_history_sequence||
  p.receipt_history_head_sha256!==verified.receipt_history_head_sha256||
  p.receipt_history_floor_sequence!==args.floor.sequence||
  p.receipt_history_floor_sha256!==args.floor.head||
  p.continuity_sequence!==verified.continuity_sequence||
  p.continuity_head_sha256!==verified.continuity_head_sha256||
  p.ledger_sequence!==args.latestLedgerPin.sequence||
  p.ledger_head_sha256!==args.latestLedgerPin.head||
  p.publication_digest_sha256!==args.latestPublicationDigest||
  p.receipt_count!==verified.receipt_count||
  p.action!=='ACKNOWLEDGE_PINNED_RECEIPT_CONTINUITY_CHECKPOINT_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Checkpoint witness split-view, replay or forged GO');
 const observed=timestamp(p.observed_at),checkpointTime=timestamp(checkpoint.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed<checkpointTime||
  observed>now||now-observed>86400000)
  throw Error('Stale, future or pre-checkpoint witness');
 let key;
 try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted independent witness key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid witness Ed25519 signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid independent witness Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-continuity-checkpoint-witness-verification/1',
  result:'PINNED_RECEIPT_CONTINUITY_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  checkpoint_sha256:sha(checkpointBytes),
  receipt_history_sha256:verified.receipt_history_sha256,
  receipt_history_sequence:verified.receipt_history_sequence,
  receipt_history_head_sha256:verified.receipt_history_head_sha256,
  receipt_count:verified.receipt_count,
  root_activated:false,transfer_performed:false,evidence_usable:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,
  limitation:'Separate Ed25519 keys and declared operators do not prove physical independence, live revocation or remote custody'
 });
}
module.exports={verifyReceiptContinuityCheckpointWitness,DOMAIN};
