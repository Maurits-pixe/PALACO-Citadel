'use strict';
// v7.46 — separately signed, read-only checkpoint of exact v7.45 history.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-checkpoint-attestation-witness-continuity.cjs');
const DOMAIN='PALACO-CITADEL-ATTESTATION-WITNESS-CONTINUITY-CHECKPOINT-V1\n';
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','checkpoint_id','signer_id','history_sha256','history_sequence',
 'history_head_sha256','history_floor_sequence','history_floor_sha256',
 'attestation_succession_sequence','attestation_succession_head_sha256',
 'lineage_sequence','lineage_head_sha256',
 'checkpoint_succession_sequence','checkpoint_succession_head_sha256',
 'continuity_sequence','continuity_head_sha256',
 'transition_ledger_sequence','transition_ledger_head_sha256',
 'observed_at','action','decision','publication','release_approved','remote_custody_proven'];
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...keys].sort());
const validPin=p=>p&&Number.isSafeInteger(p.sequence)&&p.sequence>0&&HEX.test(p.head||'');
function verifyCheckpoint(historyBytes,contexts,floor,attestationPin,lineagePin,
 checkpointPin,continuityPin,ledgerPin,now,checkpointBytes,signerTrust,
 externalHistoryPin,spentIds=[]){
 if(!Buffer.isBuffer(historyBytes)||!Buffer.isBuffer(checkpointBytes)||
 checkpointBytes.length<1||checkpointBytes.length>16000||
 !validPin(floor)||!validPin(attestationPin)||!validPin(lineagePin)||
 !validPin(checkpointPin)||!validPin(continuityPin)||!validPin(ledgerPin)||
 !validPin(externalHistoryPin)||
 !Number.isSafeInteger(now)||now<0||
 !signerTrust||!ID.test(signerTrust.signerId||'')||
 !ID.test(signerTrust.operatorDomain||'')||
 !ID.test(signerTrust.archiveOperatorDomain||'')||
 signerTrust.operatorDomain===signerTrust.archiveOperatorDomain||
 signerTrust.status!=='ACTIVE'||!HEX.test(signerTrust.spkiSha256||'')||
 !Array.isArray(spentIds)||spentIds.some(x=>!HEX.test(x))||
 new Set(spentIds).size!==spentIds.length)
 throw Error('Missing independent external pins, active signing trust or replay registry');
 // Recheck the entire original witness history and every original Ed25519 envelope.
 const verified=verifyContinuity(historyBytes,contexts,floor,attestationPin,
  lineagePin,checkpointPin,continuityPin,ledgerPin,now);
 if(verified.sequence!==externalHistoryPin.sequence||
 verified.head!==externalHistoryPin.head)
 throw Error('Checkpoint history split-view versus independent external exact head');
 const previousKeys=new Set(),previousDomains=new Set();
 const walk=(x)=>{
  if(!x||typeof x!=='object')return;
  for(const field of ['witnessTrust','attesterTrust','checkpointTrust','previousRoot',
   'successorRoot','rosterWitness','independentWitness']){
   const p=x[field];
   if(p&&typeof p==='object'){
    if(typeof p.spkiSha256==='string')previousKeys.add(p.spkiSha256);
    if(typeof p.operatorDomain==='string')previousDomains.add(p.operatorDomain);
   }
  }
  for(const field of ['attestationContexts','lineageContexts','successionContexts',
   'continuityContexts','transitionContexts'])
   if(Array.isArray(x[field]))for(const child of x[field])walk(child);
 };
 for(const c of contexts)walk(c);
 if(previousKeys.has(signerTrust.spkiSha256)||
 previousDomains.has(signerTrust.operatorDomain))
 throw Error('Checkpoint signer overlaps historical witness or operator');
 let envelope;
 try{envelope=JSON.parse(checkpointBytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint envelope');}
 if(!checkpointBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,KEYS))
 throw Error('Noncanonical checkpoint envelope');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.checkpoint-attestation-witness-continuity-checkpoint/1'||
 !HEX.test(p.checkpoint_id||'')||spentIds.includes(p.checkpoint_id)||
 p.signer_id!==signerTrust.signerId||
 p.history_sha256!==sha(historyBytes)||
 p.history_sequence!==verified.sequence||p.history_head_sha256!==verified.head||
 p.history_floor_sequence!==floor.sequence||p.history_floor_sha256!==floor.head||
 p.attestation_succession_sequence!==attestationPin.sequence||
 p.attestation_succession_head_sha256!==attestationPin.head||
 p.lineage_sequence!==lineagePin.sequence||p.lineage_head_sha256!==lineagePin.head||
 p.checkpoint_succession_sequence!==checkpointPin.sequence||
 p.checkpoint_succession_head_sha256!==checkpointPin.head||
 p.continuity_sequence!==continuityPin.sequence||
 p.continuity_head_sha256!==continuityPin.head||
 p.transition_ledger_sequence!==ledgerPin.sequence||
 p.transition_ledger_head_sha256!==ledgerPin.head||
 p.action!=='ACKNOWLEDGE_PINNED_ATTESTATION_WITNESS_HISTORY_FOR_REVIEW_ONLY'||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Checkpoint history, externally anchored pins, replay or HOLD boundary mismatch');
 if(typeof p.observed_at!=='string'||
 !/^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ$/.test(p.observed_at)||
 !Number.isFinite(Date.parse(p.observed_at))||
 new Date(p.observed_at).toISOString().replace('.000Z','Z')!==p.observed_at||
 Date.parse(p.observed_at)>now||now-Date.parse(p.observed_at)>86400000)
 throw Error('Stale, future or noncanonical signed checkpoint time');
 let key;
 try{
  key=crypto.createPublicKey(signerTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==signerTrust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted checkpoint key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid checkpoint signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
 throw Error('Invalid checkpoint Ed25519 signature');
 return Object.freeze({
  schema:'palaco.citadel.atelier.checkpoint-attestation-witness-continuity-checkpoint-verification/1',
  result:'PINNED_WITNESS_HISTORY_CHECKPOINT_VERIFIED_FOR_REVIEW_ONLY',
  history_sha256:sha(historyBytes),history_sequence:verified.sequence,
  history_head_sha256:verified.head,checkpoint_id:p.checkpoint_id,
  root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Caller-provided external pins and trust are not independently published or live-revocation checked'
 });
}
module.exports={verifyCheckpoint,DOMAIN};
