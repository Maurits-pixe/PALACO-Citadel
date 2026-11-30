'use strict';
// v7.30 — append-only evidence continuity for second-layer revocation checkpoint witnesses.
// Every v7.29 Ed25519 signature and complete v7.28 proof chain are reverified.
// This verifier neither authorizes new roots nor stores independently pinned evidence.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyCheckpointWitness}=require('./github-revocation-lineage-checkpoint.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const ENTRY=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','lineage_sequence',
 'lineage_sha256','lineage_head_sha256','roster_sequence','roster_sha256',
 'observed_at','decision','publication','release_approved'];
const EXACT=(v,fields)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...fields].sort());
function entryHash(entry){const {entry_sha256,...body}=entry;return sha(canonical(body));}
function entryFor(checked,observationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(observationBytes)||!trust||!HEX.test(trust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original signed checkpoint evidence and witness pin required');
 let p;try{p=JSON.parse(observationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed checkpoint witness');}
 const entry={schema:'palaco.citadel.atelier.revocation-checkpoint-continuity-entry/1',
  sequence,previous_sha256:previous,observation_id:checked.observation_id,
  observation_sha256:sha(observationBytes),witness_id:checked.witness_id,
  witness_spki_sha256:trust.spkiSha256,
  lineage_sequence:checked.lineage_sequence,lineage_sha256:checked.lineage_sha256,
  lineage_head_sha256:checked.lineage_head_sha256,
  roster_sequence:checked.roster_sequence,roster_sha256:checked.roster_sha256,
  observed_at:p.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 entry.entry_sha256=entryHash(entry);return entry;
}
function verifyContinuity(bytes,contexts,floor,latestLineagePin,latestRosterPin,now,spent=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!floor||
 !Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !latestLineagePin||!Number.isSafeInteger(latestLineagePin.sequence)||
 latestLineagePin.sequence<1||!HEX.test(latestLineagePin.head||'')||
 !latestRosterPin||!Number.isSafeInteger(latestRosterPin.sequence)||
 latestRosterPin.sequence<1||!HEX.test(latestRosterPin.head||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spent)||spent.some(x=>!HEX.test(x))||new Set(spent).size!==spent.length)
 throw Error('Independent nonzero continuity, latest lineage and roster pins required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed checkpoint witness continuity');}
 if(!bytes.equals(canonical(doc))||
 !EXACT(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.revocation-checkpoint-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||doc.decision!=='HOLD'||
 doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Invalid or unauthorized checkpoint witness continuity');
 let previous=null,previousTime=-1,previousLineage=[],previousRoster=[],last=null;
 const ids=new Set(),envelopes=new Set(),identityPins=new Map();
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],ctx=contexts[i];
  if(!EXACT(e,ENTRY)||
   e.schema!=='palaco.citadel.atelier.revocation-checkpoint-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','observation_id','observation_sha256','witness_spki_sha256',
    'lineage_sha256','lineage_head_sha256','roster_sha256'].some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   !Number.isSafeInteger(e.lineage_sequence)||e.lineage_sequence<1||
   !Number.isSafeInteger(e.roster_sequence)||e.roster_sequence<1||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
   e.entry_sha256!==entryHash(e))
   throw Error('Invalid checkpoint witness entry or broken hash chain');
  if(ids.has(e.observation_id)||envelopes.has(e.observation_sha256)||
   spent.includes(e.observation_id))
   throw Error('Replayed or externally spent checkpoint observation');
  if(!ctx||!Buffer.isBuffer(ctx.observationBytes)||
   sha(ctx.observationBytes)!==e.observation_sha256||
   !Buffer.isBuffer(ctx.lineageBytes)||!Array.isArray(ctx.lineageContexts)||
   !ctx.witnessTrust||ctx.witnessTrust.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing original signed checkpoint proof and pinned trust');
  let claim;try{claim=JSON.parse(ctx.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed checkpoint observation');}
  if(claim?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Invalid or inconsistent checkpoint observation timestamp');
  const timestamp=Date.parse(e.observed_at);
  if(timestamp<previousTime)throw Error('Checkpoint witness chronology rolled back');
  if(identityPins.has(e.witness_id)&&identityPins.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent checkpoint witness key substitution');
  let lineage;try{lineage=JSON.parse(ctx.lineageBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed original lineage bytes');}
  if(!Array.isArray(lineage)||lineage.length!==e.lineage_sequence||
   lineage.length<previousLineage.length||
   previousLineage.some((x,j)=>JSON.stringify(x)!==JSON.stringify(lineage[j])))
   throw Error('Revocation lineage fork, truncated prefix or rollback');
  if(!Array.isArray(ctx.lineageContexts)||ctx.lineageContexts.length!==lineage.length)
   throw Error('Missing original revocation observation contexts');
  const latestRoster=ctx.lineageContexts.at(-1)?.rosterBytes;
  if(!Array.isArray(latestRoster)||latestRoster.length!==e.roster_sequence||
   latestRoster.length<previousRoster.length||
   previousRoster.some((x,j)=>!Buffer.isBuffer(latestRoster[j])||!x.equals(latestRoster[j])))
   throw Error('Historic revocation roster fork or rollback');
  const checked=verifyCheckpointWitness(ctx.lineageBytes,ctx.lineageContexts,
   ctx.lineageFloor,{sequence:e.roster_sequence,head:e.roster_sha256},
   now,ctx.observationBytes,ctx.witnessTrust,[...ids,...spent],
   ctx.spentRevocationIds||[]);
  if(checked.observation_id!==e.observation_id||checked.witness_id!==e.witness_id||
   checked.lineage_sha256!==e.lineage_sha256||
   checked.lineage_sequence!==e.lineage_sequence||
   checked.lineage_head_sha256!==e.lineage_head_sha256||
   checked.roster_sequence!==e.roster_sequence||
   checked.roster_sha256!==e.roster_sha256)
   throw Error('Signed checkpoint does not bind historical continuity entry');
  previous=e.entry_sha256;previousTime=timestamp;
  previousLineage=lineage;previousRoster=latestRoster;
  ids.add(e.observation_id);envelopes.add(e.observation_sha256);
  identityPins.set(e.witness_id,e.witness_spki_sha256);last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Checkpoint continuity rollback or diverging external floor');
 if(last.lineage_sequence!==latestLineagePin.sequence||
 last.lineage_head_sha256!==latestLineagePin.head||
 last.roster_sequence!==latestRosterPin.sequence||
 last.roster_sha256!==latestRosterPin.head)
 throw Error('Checkpoint continuity split-view against independently pinned latest head');
 return {schema:'palaco.citadel.atelier.revocation-checkpoint-continuity-verification/1',
  result:'PINNED_REVOCATION_CHECKPOINT_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,checkpoint_observation_count:ids.size,
  lineage_sequence:last.lineage_sequence,lineage_head_sha256:last.lineage_head_sha256,
  roster_sequence:last.roster_sequence,roster_sha256:last.roster_sha256,
  root_activated:false,transfer_performed:false,remote_custody_proven:false,
  actual_independence_proven:false,decision:'HOLD',publication:'DENY',
  release_approved:false,evidence_usable:false,
  limitation:'Offline chain verification against externally supplied exact pins; independent storage, authoritative revocations and release remain unproven'};
}
module.exports={entryFor,entryHash,verifyContinuity};
