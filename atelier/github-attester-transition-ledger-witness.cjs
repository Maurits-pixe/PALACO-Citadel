'use strict';
// v7.36 — separate Ed25519 witness to exact v7.35 transition ledger.
// Verification is offline and review-only: no new roots become operational.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLedger}=require('./github-attester-root-transition-ledger.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-ATTESTER-TRANSITION-LEDGER-WITNESS-V1\n';
const FIELDS=['schema','witness_id','observation_id','ledger_sha256',
 'ledger_sequence','ledger_head_sha256','minimum_sequence','minimum_head_sha256',
 'initial_root_spki_sha256','latest_candidate_root_spki_sha256',
 'transition_count','observed_at','action','decision','publication',
 'release_approved','remote_custody_proven'];
const exact=(e,keys)=>e!==null&&typeof e==='object'&&!Array.isArray(e)&&
 JSON.stringify(Object.keys(e).sort())===JSON.stringify([...keys].sort());
function timestamp(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical transition-ledger witness timestamp');
 return Date.parse(s);
}
function verifyWitness(ledgerBytes,contexts,floor,now,observationBytes,trust,
 spentObservations=[],spentTransitions=[]){
 const verified=verifyLedger(ledgerBytes,contexts,floor,now,spentTransitions);
 if(!Buffer.isBuffer(observationBytes)||observationBytes.length<1||
 observationBytes.length>16000||
 !trust||!ID.test(trust.witnessId||'')||
 !ID.test(trust.operatorDomain||'')||
 !ID.test(trust.archiveOperatorDomain||'')||
 !HEX.test(trust.spkiSha256||'')||
 trust.operatorDomain===trust.archiveOperatorDomain||
 trust.status!=='ACTIVE'||
 !Array.isArray(spentObservations)||
 spentObservations.some(x=>!HEX.test(x))||
 new Set(spentObservations).size!==spentObservations.length)
 throw Error('Missing externally pinned active transition-ledger witness or replay history');
 const prohibitedKeys=new Set(),prohibitedOperators=new Set();
 for(const c of contexts){
  if(!c||!c.previousRoot||!c.successorRoot||
   !c.rosterWitness||!c.independentWitness)
   throw Error('Missing original transition signer roles');
  for(const s of [c.previousRoot,c.successorRoot,c.rosterWitness,c.independentWitness]){
   if(!HEX.test(s.spkiSha256||'')||!ID.test(s.operatorDomain||''))
    throw Error('Invalid historic signer key or operator');
   prohibitedKeys.add(s.spkiSha256);prohibitedOperators.add(s.operatorDomain);
  }
  if(trust.archiveOperatorDomain!==c.previousRoot.archiveOperatorDomain)
   throw Error('Archive operator binding differs from signed transition');
 }
 if(prohibitedKeys.has(trust.spkiSha256)||
 prohibitedOperators.has(trust.operatorDomain))
 throw Error('Transition-ledger witness shares a historical signer or operator');
 let envelope;try{envelope=JSON.parse(observationBytes.toString('utf8'));}
 catch{throw Error('Malformed transition-ledger observation JSON');}
 if(!observationBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
 throw Error('Noncanonical transition-ledger witness');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.attester-transition-ledger-witness/1'||
 p.action!=='ACKNOWLEDGE_PINNED_ATTESTER_TRANSITION_LEDGER_FOR_REVIEW_ONLY'||
 p.witness_id!==trust.witnessId||!HEX.test(p.observation_id||'')||
 spentObservations.includes(p.observation_id)||
 p.ledger_sha256!==sha(ledgerBytes)||
 p.ledger_sequence!==verified.sequence||
 p.ledger_head_sha256!==verified.head||
 p.minimum_sequence!==floor.sequence||
 p.minimum_head_sha256!==floor.head||
 p.initial_root_spki_sha256!==verified.initial_root_spki_sha256||
 p.latest_candidate_root_spki_sha256!==verified.latest_candidate_root_spki_sha256||
 p.transition_count!==verified.transition_ids.length||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Transition-ledger witness split-view, replay or forged GO');
 const seen=timestamp(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||seen>now||now-seen>86400000)
 throw Error('Stale or future transition-ledger observation');
 let publicKey;try{
  publicKey=crypto.createPublicKey(trust.publicKeyPem);
  if(publicKey.asymmetricKeyType!=='ed25519'||
   sha(publicKey.export({format:'der',type:'spki'}))!==trust.spkiSha256)
   throw Error('SPKI pin mismatch');
 }catch(e){throw Error('Untrusted transition-ledger witness key: '+e.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid transition-ledger witness signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),
 publicKey,signature))
 throw Error('Invalid transition-ledger witness Ed25519 signature');
 return {schema:'palaco.citadel.atelier.attester-transition-ledger-witness-verification/1',
  result:'PINNED_ATTESTER_TRANSITION_LEDGER_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  ledger_sha256:sha(ledgerBytes),ledger_sequence:verified.sequence,
  ledger_head_sha256:verified.head,
  minimum_sequence:floor.sequence,minimum_head_sha256:floor.head,
  initial_root_spki_sha256:verified.initial_root_spki_sha256,
  latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
  transition_count:verified.transition_ids.length,
  successor_root_activated:false,transition_authorized:false,
  remote_custody_proven:false,actual_independence_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Signature and complete historical evidence checked against supplied external minimum; true independent custody, current revocation status and release authority unproven'};
}
module.exports={verifyWitness,DOMAIN};
