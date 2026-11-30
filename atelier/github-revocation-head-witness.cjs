'use strict';
// v7.27 — independently pinned Ed25519 attestation to the current revocation head.
// Verifies the complete v7.26 history first. Never approves release or remote custody.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyRevocationContinuity}=require('./github-witness-revocation-continuity.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-REVOCATION-HEAD-WITNESS-V1\n';
const KEYS=['schema','witness_id','observation_id','roster_sequence',
 'roster_sha256','continuity_sequence','continuity_head_sha256',
 'revoked_key_count','revoked_keys_sha256','observed_at','action',
 'decision','publication','release_approved','remote_custody_proven'];
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function timestamp(value){
 if(typeof value!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)||
 !Number.isFinite(Date.parse(value))||
 new Date(value).toISOString().replace('.000Z','Z')!==value)
 throw Error('Invalid revocation witness UTC timestamp');
 return Date.parse(value);
}
function verifyRevocationWitness(continuityBytes,contexts,continuityFloor,now,
 rosterBytes,rootTrust,latestRosterPin,raw,witnessTrust,spentObservationIds=[],
 spentContinuityIds=[]){
 const checked=verifyRevocationContinuity(continuityBytes,contexts,continuityFloor,
  now,rosterBytes,rootTrust,latestRosterPin,spentContinuityIds);
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>16000||
 !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
 !ID.test(witnessTrust.operatorDomain||'')||
 !ID.test(witnessTrust.archiveOperatorDomain||'')||
 witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
 witnessTrust.status!=='ACTIVE'||!HEX.test(witnessTrust.spkiSha256||'')||
 witnessTrust.spkiSha256===rootTrust.spkiSha256||
 !Array.isArray(spentObservationIds)||spentObservationIds.some(x=>!HEX.test(x))||
 new Set(spentObservationIds).size!==spentObservationIds.length)
 throw Error('Missing independent active revocation witness or replay context');
 let e;try{e=JSON.parse(raw.toString('utf8'));}catch{throw Error('Malformed revocation witness JSON');}
 if(!raw.equals(canonical(e))||!exact(e,['payload','signature'])||!exact(e.payload,KEYS))
 throw Error('Noncanonical revocation witness envelope');
 const p=e.payload,roster=JSON.parse(rosterBytes.at(-1).toString('utf8')).payload;
 const revoked=roster.entries.filter(x=>x.status==='REVOKED')
  .map(x=>({witness_id:x.witness_id,spki_sha256:x.spki_sha256})).sort((a,b)=>a.witness_id.localeCompare(b.witness_id));
 if(p.schema!=='palaco.citadel.atelier.revocation-head-witness/1'||
 p.action!=='ACKNOWLEDGE_PINNED_REVOCATION_HEAD_FOR_REVIEW_ONLY'||
 p.witness_id!==witnessTrust.witnessId||!HEX.test(p.observation_id||'')||
 spentObservationIds.includes(p.observation_id)||
 p.roster_sequence!==checked.roster_sequence||
 p.roster_sha256!==checked.roster_sha256||
 p.continuity_sequence!==checked.continuity_sequence||
 p.continuity_head_sha256!==checked.continuity_head_sha256||
 p.revoked_key_count!==revoked.length||
 p.revoked_keys_sha256!==sha(canonical(revoked))||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Revocation head split-view, replay or forged authority');
 // Observation key must be separate from the archive operator and roster root,
 // and must not be revoked by the very signed roster it is attesting.
 if(roster.archive_operator_domain!==witnessTrust.archiveOperatorDomain||
 roster.entries.some(x=>x.spki_sha256===witnessTrust.spkiSha256&&x.status==='REVOKED'))
 throw Error('Revocation witness has conflicted role or revoked key');
 const observed=timestamp(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed>now||now-observed>86400000)
 throw Error('Stale or future revocation head observation');
 let pub;
 try{
  pub=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(pub.asymmetricKeyType!=='ed25519'||
   sha(pub.export({type:'spki',format:'der'}))!==witnessTrust.spkiSha256)
   throw Error('Witness SPKI fingerprint mismatch');
 }catch(err){throw Error('Untrusted revocation witness key: '+err.message);}
 if(typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))
 throw Error('Invalid revocation witness signature encoding');
 const sig=Buffer.from(e.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==e.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),pub,sig))
 throw Error('Invalid revocation witness Ed25519 signature');
 return {schema:'palaco.citadel.atelier.revocation-head-witness-verification/1',
  result:'PINNED_REVOCATION_HEAD_WITNESS_VERIFIED_FOR_MANUAL_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  roster_sequence:checked.roster_sequence,roster_sha256:checked.roster_sha256,
  continuity_sequence:checked.continuity_sequence,
  continuity_head_sha256:checked.continuity_head_sha256,
  revoked_key_count:revoked.length,revoked_keys_sha256:sha(canonical(revoked)),
  root_activated:false,remote_custody_proven:false,actual_independence_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline witness signature to exact externally pinned revocation head only; external anchor freshness, independence and custody are unproven'};
}
module.exports={verifyRevocationWitness,DOMAIN};
