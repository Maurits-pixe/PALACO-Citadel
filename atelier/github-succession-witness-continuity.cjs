'use strict';
// v7.25: fail-closed, read-only continuity of independently signed ledger observations.
// Local evidence verification only. Pins and revocations must be administered out of band.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitness}=require('./github-succession-ledger-witness.cjs');
const HASH=/^[a-f0-9]{64}$/;
const EXACT=(v,k)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...k].sort());
const FIELDS=['schema','sequence','observation_id','observation_sha256',
 'witness_id','witness_spki_sha256','ledger_sha256','ledger_sequence',
 'ledger_head_sha256','previous_sha256','entry_sha256','decision','publication',
 'release_approved','external_custody_proven'];
function entryHash(e){
 const {entry_sha256,...rest}=e;return sha(canonical(rest));
}
function entryFor(result,observationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(observationBytes)||!trust||!HASH.test(trust.spkiSha256||''))
 throw Error('Signed observation and pinned witness identity required');
 const e={schema:'palaco.citadel.atelier.succession-witness-continuity-entry/1',
  sequence,observation_id:result.observation_id,
  observation_sha256:sha(observationBytes),witness_id:result.witness_id,
  witness_spki_sha256:trust.spkiSha256,
  ledger_sha256:result.ledger_sha256,ledger_sequence:result.ledger_sequence,
  ledger_head_sha256:result.ledger_head_sha256,previous_sha256:previous,
  decision:'HOLD',publication:'DENY',release_approved:false,
  external_custody_proven:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(raw,contexts,floor,now,externallySpent=[]){
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>500000||
 !Array.isArray(contexts)||!floor||!Number.isSafeInteger(floor.sequence)||
 floor.sequence<1||!HASH.test(floor.head||'')||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(externallySpent)||
 externallySpent.some(x=>!HASH.test(x))||
 new Set(externallySpent).size!==externallySpent.length)
 throw Error('Pinned nonzero witness continuity floor and trusted context required');
 let doc;try{doc=JSON.parse(raw.toString('utf8'));}catch{throw Error('Malformed continuity history');}
 if(!raw.equals(canonical(doc))||
 !EXACT(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.succession-witness-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||!Array.isArray(doc.entries)||
 doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||doc.decision!=='HOLD'||
 doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Invalid or unauthorized witness continuity history');
 let lastHash=null,lastLedger=null,lastTime=-1;
 const seenIds=new Set(),seenEnvelope=new Set(),pins=new Set(),identities=new Map();
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!EXACT(e,FIELDS)||e.schema!=='palaco.citadel.atelier.succession-witness-continuity-entry/1'||
  e.sequence!==i+1||e.previous_sha256!==lastHash||
  ['observation_id','observation_sha256','witness_spki_sha256','ledger_sha256',
   'ledger_head_sha256','entry_sha256'].some(k=>!HASH.test(e[k]||''))||
  !Number.isSafeInteger(e.ledger_sequence)||e.ledger_sequence<1||
  typeof e.witness_id!=='string'||e.witness_id.length<3||
  e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
  e.external_custody_proven!==false||e.entry_sha256!==entryHash(e))
   throw Error('Invalid continuity entry hash, order or forged authority');
  if(seenIds.has(e.observation_id)||seenEnvelope.has(e.observation_sha256)||
   externallySpent.includes(e.observation_id))
   throw Error('Replayed signed observation or consumed witness ID');
  if(!c||!Buffer.isBuffer(c.observationBytes)||
   sha(c.observationBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.ledgerBytes)||!c.witnessTrust||
   c.witnessTrust.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing signed observation, ledger or external witness trust pin');
  let claim;try{claim=JSON.parse(c.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed witness observation');}
  const observed=Date.parse(claim?.observed_at);
  if(!Number.isFinite(observed)||observed<lastTime)
   throw Error('Witness observation chronology rolled back');
  // Reject outdated or revoked trust metadata, both when first seen and on
  // an existing witness identity reused in later observations.
  const witnessKey=e.witness_id+'|'+e.witness_spki_sha256;
  if(c.witnessTrust.status!=='ACTIVE')throw Error('Revoked witness in continuity history');
  if(identities.has(e.witness_id)&&identities.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Witness identity key changed without a verified transition');
  identities.set(e.witness_id,e.witness_spki_sha256);
  if(lastLedger){
   const before=lastLedger.entries,after=JSON.parse(c.ledgerBytes.toString('utf8')).entries;
   if(after.length<before.length||before.some((v,j)=>JSON.stringify(v)!==JSON.stringify(after[j])))
    throw Error('Ledger history fork, truncation or retroactive mutation');
  }
  const checked=verifyWitness(c.ledgerBytes,c.transitionContexts,c.ledgerFloor,now,
   c.observationBytes,c.witnessTrust,[...seenIds,...externallySpent]);
  if(checked.observation_id!==e.observation_id||checked.witness_id!==e.witness_id||
   checked.ledger_sha256!==e.ledger_sha256||
   checked.ledger_sequence!==e.ledger_sequence||
   checked.ledger_head_sha256!==e.ledger_head_sha256)
   throw Error('Witness continuity does not bind verified evidence');
  pins.add(witnessKey);seenIds.add(e.observation_id);
  seenEnvelope.add(e.observation_sha256);lastHash=e.entry_sha256;
  lastLedger=JSON.parse(c.ledgerBytes.toString('utf8'));lastTime=observed;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Witness continuity rolled back or split from external floor');
 return {schema:'palaco.citadel.atelier.succession-witness-continuity-verification/1',
  result:'PINNED_SUCCESSION_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:lastHash,observation_count:seenIds.size,
  witnessed_ledger_sequence:lastLedger.entries.length,
  witness_key_count:pins.size,
  actual_independence_proven:false,remote_custody_proven:false,root_activated:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Verified signed observations and exact external floors only; out-of-band trust, revocation history and remote custody are not established'};
}
module.exports={entryFor,entryHash,verifyContinuity};
