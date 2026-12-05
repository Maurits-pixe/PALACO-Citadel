'use strict';
// v7.58: domain-separated Ed25519 checkpoint of exact original v7.57 witness history.
// Read-only rechecks every signed historical layer; GO-13 HOLD/DENY cannot be bypassed.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-receipt-checkpoint-witness-continuity.cjs');
const DOMAIN='PALACO-CITADEL-RECEIPT-CHECKPOINT-WITNESS-CONTINUITY-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','checkpoint_id','signer_id','witness_history_sha256',
 'witness_history_sequence','witness_history_head_sha256',
 'witness_history_floor_sequence','witness_history_floor_sha256',
 'receipt_history_sequence','receipt_history_head_sha256',
 'continuity_sequence','continuity_head_sha256','ledger_sequence',
 'ledger_head_sha256','publication_digest_sha256','observation_count',
 'observed_at','action','decision','publication','release_approved',
 'remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function verifyWitnessContinuityCheckpoint(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing signed witness continuity checkpoint inputs');
 const {witnessHistoryBytes,contexts,floor,latestReceiptPin,latestContinuityPin,
  latestLedgerPin,latestPublicationDigest,now,checkpointBytes,checkpointTrust,
  externalWitnessHistoryPin,spentCheckpointIds=[],spentObservationIds=[]}=args;
 if(!Buffer.isBuffer(witnessHistoryBytes)||!Buffer.isBuffer(checkpointBytes)||
  checkpointBytes.length<1||checkpointBytes.length>16000||
  !Array.isArray(contexts)||!pin(floor)||!pin(latestReceiptPin)||
  !pin(latestContinuityPin)||!pin(latestLedgerPin)||!pin(externalWitnessHistoryPin)||
  !HEX.test(latestPublicationDigest||'')||!Number.isSafeInteger(now)||now<0||
  !checkpointTrust||!ID.test(checkpointTrust.signerId||'')||
  !ID.test(checkpointTrust.operatorDomain||'')||
  !ID.test(checkpointTrust.archiveOperatorDomain||'')||
  checkpointTrust.operatorDomain===checkpointTrust.archiveOperatorDomain||
  checkpointTrust.status!=='ACTIVE'||!HEX.test(checkpointTrust.spkiSha256||'')||
  !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
  new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
  throw Error('Independent nonzero external pins and distinct active checkpoint signer required');
 // Fully reverify every original v7.56 witness and underlying Ed25519 chain.
 const checked=verifyContinuity(witnessHistoryBytes,contexts,floor,
  latestReceiptPin,latestContinuityPin,latestLedgerPin,
  latestPublicationDigest,now,spentObservationIds);
 if(checked.sequence!==externalWitnessHistoryPin.sequence||
  checked.head!==externalWitnessHistoryPin.head)
  throw Error('Witness history checkpoint split-view versus independent external head');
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
  for(const name of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const child of x[name])walk(child);
 };
 for(const c of contexts)walk(c);
 if(historicKeys.has(checkpointTrust.spkiSha256)||
  historicDomains.has(checkpointTrust.operatorDomain))
  throw Error('Witness continuity checkpoint signer overlaps earlier witness or custodian');
 let env;
 try{env=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed witness continuity checkpoint envelope');}
 if(!checkpointBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical witness continuity checkpoint envelope');
 const p=env.payload;
 if(p.schema!=='palaco.citadel.atelier.receipt-checkpoint-witness-continuity-checkpoint/1'||
  !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
  p.signer_id!==checkpointTrust.signerId||
  p.witness_history_sha256!==sha(witnessHistoryBytes)||
  p.witness_history_sequence!==checked.sequence||
  p.witness_history_head_sha256!==checked.head||
  p.witness_history_floor_sequence!==floor.sequence||
  p.witness_history_floor_sha256!==floor.head||
  p.receipt_history_sequence!==checked.receipt_history_sequence||
  p.receipt_history_head_sha256!==checked.receipt_history_head_sha256||
  p.continuity_sequence!==checked.continuity_sequence||
  p.continuity_head_sha256!==checked.continuity_head_sha256||
  p.ledger_sequence!==latestLedgerPin.sequence||
  p.ledger_head_sha256!==latestLedgerPin.head||
  p.publication_digest_sha256!==latestPublicationDigest||
  p.observation_count!==checked.observation_count||
  p.action!=='ACKNOWLEDGE_PINNED_RECEIPT_CHECKPOINT_WITNESS_HISTORY_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Signed witness continuity checkpoint binding, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(p.observed_at)||
  !Number.isFinite(Date.parse(p.observed_at))||
  new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
  Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
  throw Error('Stale, future or noncanonical signed checkpoint timestamp');
 let key;
 try{
  key=crypto.createPublicKey(checkpointTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==checkpointTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted witness continuity checkpoint key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid witness continuity checkpoint signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid witness continuity checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.receipt-checkpoint-witness-continuity-checkpoint-verification/1',
  result:'PINNED_RECEIPT_CHECKPOINT_WITNESS_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_id:p.checkpoint_id,witness_history_sha256:sha(witnessHistoryBytes),
  witness_history_sequence:checked.sequence,witness_history_head_sha256:checked.head,
  observation_count:checked.observation_count,
  receipt_history_sequence:checked.receipt_history_sequence,
  receipt_history_head_sha256:checked.receipt_history_head_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  limitation:'Caller-provided external pins and signer trust do not establish independently durable publication, live revocation, secure time or off-site custody'
 });
}
module.exports={verifyWitnessContinuityCheckpoint,DOMAIN};
