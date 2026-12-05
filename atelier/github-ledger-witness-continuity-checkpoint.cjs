'use strict';
// v7.52 — separately signed checkpoint of the exact v7.51 witness-continuity history.
// Review-only: every original signed evidence layer is reverified.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-receipt-ledger-witness-continuity.cjs');
const DOMAIN='PALACO-CITADEL-LEDGER-WITNESS-CONTINUITY-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','checkpoint_id','signer_id','continuity_sha256',
 'continuity_sequence','continuity_head_sha256',
 'continuity_floor_sequence','continuity_floor_sha256',
 'ledger_sequence','ledger_head_sha256','history_sequence','history_head_sha256',
 'publication_digest_sha256','observation_count','observed_at',
 'action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
function verifyContinuityCheckpoint(args){
 if(!args||typeof args!=='object'||Array.isArray(args))
  throw Error('Missing signed witness continuity checkpoint inputs');
 const {continuityBytes,contexts,floor,latestLedgerPin,latestHistoryPin,
  latestPublicationDigest,now,checkpointBytes,checkpointTrust,
  externalContinuityPin,spentCheckpointIds=[],spentObservations=[]}=args;
 if(!Buffer.isBuffer(continuityBytes)||!Buffer.isBuffer(checkpointBytes)||
  checkpointBytes.length<1||checkpointBytes.length>16000||
  !pin(floor)||!pin(latestLedgerPin)||!pin(latestHistoryPin)||
  !pin(externalContinuityPin)||!HEX.test(latestPublicationDigest||'')||
  !Number.isSafeInteger(now)||now<0||
  !checkpointTrust||!ID.test(checkpointTrust.signerId||'')||
  !ID.test(checkpointTrust.operatorDomain||'')||
  !ID.test(checkpointTrust.archiveOperatorDomain||'')||
  checkpointTrust.operatorDomain===checkpointTrust.archiveOperatorDomain||
  checkpointTrust.status!=='ACTIVE'||!HEX.test(checkpointTrust.spkiSha256||'')||
  !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HEX.test(x))||
  new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
  throw Error('Independent nonzero external pins and active checkpoint signer required');
 const verified=verifyContinuity(continuityBytes,contexts,floor,
  latestLedgerPin,latestHistoryPin,latestPublicationDigest,now,spentObservations);
 if(verified.sequence!==externalContinuityPin.sequence||
  verified.head!==externalContinuityPin.head)
  throw Error('Witness continuity checkpoint split-view against independently pinned head');
 // Enforce declared separation from the complete supplied upstream signer lineage.
 const priorKeys=new Set(),priorDomains=new Set();
 const walk=x=>{
  if(!x||typeof x!=='object')return;
  for(const name of ['witnessTrust','attesterTrust','checkpointTrust','signerTrust',
   'previousRoot','successorRoot','rosterWitness','independentWitness']){
   const t=x[name];
   if(t&&typeof t==='object'){
    if(typeof t.spkiSha256==='string')priorKeys.add(t.spkiSha256);
    if(typeof t.operatorDomain==='string')priorDomains.add(t.operatorDomain);
   }
  }
  if(Array.isArray(x.trusts))for(const t of x.trusts)walk({signerTrust:t});
  for(const name of ['contexts','attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[name]))for(const child of x[name])walk(child);
 };
 for(const c of contexts)walk(c);
 if(priorKeys.has(checkpointTrust.spkiSha256)||
  priorDomains.has(checkpointTrust.operatorDomain))
  throw Error('Continuity checkpoint signer overlaps earlier witness or custodian');
 let env;
 try{env=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed signed continuity checkpoint JSON');}
 if(!checkpointBytes.equals(canonical(env))||
  !exact(env,['payload','signature'])||!exact(env.payload,FIELDS))
  throw Error('Noncanonical witness continuity checkpoint envelope');
 const p=env.payload;
 if(p.schema!=='palaco.citadel.atelier.ledger-witness-continuity-checkpoint/1'||
  !HEX.test(p.checkpoint_id||'')||spentCheckpointIds.includes(p.checkpoint_id)||
  p.signer_id!==checkpointTrust.signerId||
  p.continuity_sha256!==sha(continuityBytes)||
  p.continuity_sequence!==verified.sequence||
  p.continuity_head_sha256!==verified.head||
  p.continuity_floor_sequence!==floor.sequence||
  p.continuity_floor_sha256!==floor.head||
  p.ledger_sequence!==verified.ledger_sequence||
  p.ledger_head_sha256!==verified.ledger_head_sha256||
  p.history_sequence!==verified.history_sequence||
  p.history_head_sha256!==verified.history_head_sha256||
  p.publication_digest_sha256!==verified.publication_digest_sha256||
  p.observation_count!==verified.observation_count||
  p.action!=='ACKNOWLEDGE_PINNED_LEDGER_WITNESS_CONTINUITY_FOR_REVIEW_ONLY'||
  p.decision!=='HOLD'||p.publication!=='DENY'||
  p.release_approved!==false||p.remote_custody_proven!==false)
  throw Error('Continuity checkpoint binding, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
  !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(p.observed_at)||
  !Number.isFinite(Date.parse(p.observed_at))||
  new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
  Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
  throw Error('Stale, future or noncanonical signed continuity checkpoint timestamp');
 let key;
 try{
  key=crypto.createPublicKey(checkpointTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==checkpointTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted continuity checkpoint key: '+e.message);}
 if(typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))
  throw Error('Invalid continuity checkpoint signature encoding');
 const signature=Buffer.from(env.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==env.signature||
  !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
  throw Error('Invalid continuity checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.ledger-witness-continuity-checkpoint-verification/1',
  result:'PINNED_LEDGER_WITNESS_CONTINUITY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  checkpoint_id:p.checkpoint_id,continuity_sha256:sha(continuityBytes),
  continuity_sequence:verified.sequence,continuity_head_sha256:verified.head,
  ledger_sequence:verified.ledger_sequence,ledger_head_sha256:verified.ledger_head_sha256,
  observation_count:verified.observation_count,
  root_activated:false,transfer_performed:false,evidence_usable:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,
  limitation:'Externally supplied trust, pins and replay registries do not establish true independence, current revocation, secure time or durable custody'
 });
}
module.exports={verifyContinuityCheckpoint,DOMAIN};
