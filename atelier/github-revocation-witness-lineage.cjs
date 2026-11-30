'use strict';
// v7.28 — immutable, read-only lineage of signed revocation-head witness observations.
// Every observation is reverified against its complete independently pinned roster
// prefix; last roster head MUST match separately provided exact external latest pin.
// No roster/witness can become trusted via this ledger itself.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyRevocationWitness}=require('./github-revocation-head-witness.cjs');
const HASH=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','roster_sequence',
 'roster_sha256','continuity_sequence','continuity_head_sha256','revoked_keys_sha256',
 'observed_at','decision','publication','release_approved'];
const EXACT=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function entryHash(e){const {entry_sha256,...body}=e;return sha(canonical(body));}
function entryFor(verified,observationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(observationBytes)||!trust||!HASH.test(trust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HASH.test(previous)))
 throw Error('Signed revocation observation and pinned witness required');
 let p;try{p=JSON.parse(observationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed revocation witness evidence');}
 const e={schema:'palaco.citadel.atelier.revocation-witness-lineage-entry/1',
  sequence,previous_sha256:previous,observation_id:verified.observation_id,
  observation_sha256:sha(observationBytes),witness_id:verified.witness_id,
  witness_spki_sha256:trust.spkiSha256,roster_sequence:verified.roster_sequence,
  roster_sha256:verified.roster_sha256,continuity_sequence:verified.continuity_sequence,
  continuity_head_sha256:verified.continuity_head_sha256,
  revoked_keys_sha256:verified.revoked_keys_sha256,observed_at:p.observed_at,
  decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyLineage(bytes,contexts,lineageFloor,latestRosterPin,now,externallySpent=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!lineageFloor||
 !Number.isSafeInteger(lineageFloor.sequence)||lineageFloor.sequence<1||
 !HASH.test(lineageFloor.head||'')||
 !latestRosterPin||!Number.isSafeInteger(latestRosterPin.sequence)||
 latestRosterPin.sequence<1||!HASH.test(latestRosterPin.head||'')||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(externallySpent)||
 externallySpent.some(x=>!HASH.test(x))||
 new Set(externallySpent).size!==externallySpent.length)
 throw Error('Independent nonzero lineage and exact latest roster pins required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed revocation witness lineage');}
 if(!bytes.equals(canonical(doc))||
 !EXACT(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.revocation-witness-lineage/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 contexts.length!==doc.entries.length||doc.decision!=='HOLD'||
 doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Invalid or unauthorized revocation witness lineage');
 let previous=null,previousRoster=[],observedTime=-1,last=null;
 const consumed=new Set(),envelopes=new Set(),witnessKeys=new Map();
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!EXACT(e,FIELDS)||e.schema!=='palaco.citadel.atelier.revocation-witness-lineage-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','observation_id','observation_sha256','witness_spki_sha256',
    'roster_sha256','continuity_head_sha256','revoked_keys_sha256'].some(k=>!HASH.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   !Number.isSafeInteger(e.roster_sequence)||e.roster_sequence<1||
   !Number.isSafeInteger(e.continuity_sequence)||e.continuity_sequence<1||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
   e.entry_sha256!==entryHash(e))
   throw Error('Invalid revocation witness lineage entry, history or authority');
  if(consumed.has(e.observation_id)||envelopes.has(e.observation_sha256)||
   externallySpent.includes(e.observation_id))
   throw Error('Replayed or externally spent revocation observation');
  if(!c||!Buffer.isBuffer(c.observationBytes)||
   sha(c.observationBytes)!==e.observation_sha256||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256||
   !Array.isArray(c.rosterBytes)||c.rosterBytes.length!==e.roster_sequence||
   !c.rosterBytes.every(Buffer.isBuffer)||
   sha(c.rosterBytes.at(-1))!==e.roster_sha256)
   throw Error('Missing original revocation witness or roster pin binding');
  // Each later roster must include the exact full previously verified signed
  // roster prefix. No revision, rollback or fork of historical signed bytes.
  if(c.rosterBytes.length<previousRoster.length||
   previousRoster.some((r,j)=>!r.equals(c.rosterBytes[j])))
   throw Error('Revocation roster history fork or rollback');
  let p;try{p=JSON.parse(c.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed revocation observation');}
  if(p?.observed_at!==e.observed_at||typeof p.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(p.observed_at))
   throw Error('Noncanonical or divergent observation time');
  const t=Date.parse(p.observed_at);
  if(!Number.isFinite(t)||t<observedTime)
   throw Error('Revocation witness clock chronology rolled back');
  if(witnessKeys.has(e.witness_id)&&witnessKeys.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent witness re-key in revocation history');
  const checked=verifyRevocationWitness(c.continuityBytes,c.continuityContexts,
   c.continuityFloor,now,c.rosterBytes,c.rootTrust,
   {sequence:e.roster_sequence,head:e.roster_sha256},
   c.observationBytes,c.witnessTrust,[...consumed,...externallySpent],
   c.spentContinuityIds||[]);
  if(checked.observation_id!==e.observation_id||checked.witness_id!==e.witness_id||
   checked.roster_sha256!==e.roster_sha256||
   checked.roster_sequence!==e.roster_sequence||
   checked.continuity_sequence!==e.continuity_sequence||
   checked.continuity_head_sha256!==e.continuity_head_sha256||
   checked.revoked_keys_sha256!==e.revoked_keys_sha256)
   throw Error('Signed revocation witness does not bind lineage entry');
  witnessKeys.set(e.witness_id,e.witness_spki_sha256);
  consumed.add(e.observation_id);envelopes.add(e.observation_sha256);
  previous=e.entry_sha256;last=e;observedTime=t;previousRoster=c.rosterBytes;
 }
 if(doc.entries.length<lineageFloor.sequence||
 doc.entries[lineageFloor.sequence-1].entry_sha256!==lineageFloor.head)
 throw Error('Revocation witness lineage rollback or divergent external pin');
 if(last.roster_sequence!==latestRosterPin.sequence||
 last.roster_sha256!==latestRosterPin.head)
 throw Error('Revocation witness lineage does not match independently pinned latest roster');
 return {schema:'palaco.citadel.atelier.revocation-witness-lineage-verification/1',
  result:'PINNED_REVOCATION_WITNESS_LINEAGE_VERIFIED_FOR_MANUAL_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,observation_count:consumed.size,
  roster_sequence:last.roster_sequence,roster_sha256:last.roster_sha256,
  root_activated:false,remote_custody_proven:false,actual_independence_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Locally reverified signature history relative to independently supplied exact latest roster and lineage pins; real remote custody and administrative independence remain unproven'};
}
module.exports={entryFor,entryHash,verifyLineage};
