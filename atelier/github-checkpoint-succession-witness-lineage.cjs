'use strict';
// v7.41 — immutable signed-witness lineage over v7.40 checkpoint succession.
// Every original Ed25519 witness and the full signed trust history is verified.
// This evaluator never activates a root, rotates a key or releases evidence.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitness}=require('./github-transition-checkpoint-succession-witness.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','succession_sha256',
 'succession_sequence','succession_head_sha256','succession_floor_sequence',
 'succession_floor_sha256','continuity_sequence','continuity_head_sha256',
 'ledger_sequence','ledger_head_sha256','latest_candidate_root_spki_sha256',
 'observed_at','decision','publication','release_approved'];
const exact=(x,f)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...f].sort());
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,observationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(observationBytes)||!verified||!trust||
 !HEX.test(trust.spkiSha256||'')||!Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original signed checkpoint witness and external signer pin required');
 let p;try{p=JSON.parse(observationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed signed succession observation');}
 const e={schema:'palaco.citadel.atelier.checkpoint-succession-witness-lineage-entry/1',
  sequence,previous_sha256:previous,observation_id:verified.observation_id,
  observation_sha256:sha(observationBytes),witness_id:verified.witness_id,
  witness_spki_sha256:trust.spkiSha256,
  succession_sha256:verified.succession_sha256,
  succession_sequence:verified.succession_sequence,
  succession_head_sha256:verified.succession_head_sha256,
  succession_floor_sequence:verified.succession_floor_sequence,
  succession_floor_sha256:verified.succession_floor_sha256,
  continuity_sequence:verified.continuity_sequence,
  continuity_head_sha256:verified.continuity_head_sha256,
  ledger_sequence:verified.ledger_sequence,
  ledger_head_sha256:verified.ledger_head_sha256,
  latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
  observed_at:p.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyLineage(bytes,contexts,floor,latestSuccessionPin,
 latestContinuityPin,latestLedgerPin,now,spent=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!floor||
 !Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !latestSuccessionPin||!Number.isSafeInteger(latestSuccessionPin.sequence)||
 latestSuccessionPin.sequence<1||!HEX.test(latestSuccessionPin.head||'')||
 !latestContinuityPin||!Number.isSafeInteger(latestContinuityPin.sequence)||
 latestContinuityPin.sequence<1||!HEX.test(latestContinuityPin.head||'')||
 !latestLedgerPin||!Number.isSafeInteger(latestLedgerPin.sequence)||
 latestLedgerPin.sequence<1||!HEX.test(latestLedgerPin.head||'')||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spent)||
 spent.some(x=>!HEX.test(x))||new Set(spent).size!==spent.length)
 throw Error('Independent witness lineage floor and exact latest succession/continuity/ledger pins required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed witness lineage JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.checkpoint-succession-witness-lineage/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized checkpoint succession witness lineage');
 let prevHash=null,prevTime=-1,last=null,prevSuccession=[],prevContinuity=[],prevLedger=[];
 const ids=new Set(),envelopes=new Set(),identities=new Map();
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.checkpoint-succession-witness-lineage-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==prevHash||
   ['entry_sha256','observation_id','observation_sha256','witness_spki_sha256',
    'succession_sha256','succession_head_sha256','succession_floor_sha256',
    'continuity_head_sha256','ledger_head_sha256',
    'latest_candidate_root_spki_sha256'].some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   !Number.isSafeInteger(e.succession_sequence)||e.succession_sequence<1||
   !Number.isSafeInteger(e.succession_floor_sequence)||
   e.succession_floor_sequence<1||
   e.succession_floor_sequence>e.succession_sequence||
   !Number.isSafeInteger(e.continuity_sequence)||e.continuity_sequence<1||
   !Number.isSafeInteger(e.ledger_sequence)||e.ledger_sequence<1||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
   e.entry_sha256!==entryHash(e))
   throw Error('Invalid lineage entry, hash or signed HOLD boundary');
  if(ids.has(e.observation_id)||envelopes.has(e.observation_sha256)||
   spent.includes(e.observation_id))
   throw Error('Replayed or externally spent checkpoint succession witness');
  if(!c||!Buffer.isBuffer(c.observationBytes)||
   sha(c.observationBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.successionBytes)||!Array.isArray(c.successionContexts)||
   c.successionContexts.length!==e.succession_sequence||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing original signed witness or externally pinned signer');
  let payload;try{payload=JSON.parse(c.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed original witness payload');}
  if(payload?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Inconsistent signed witness time');
  const timestamp=Date.parse(e.observed_at);
  if(timestamp<prevTime)throw Error('Witness lineage chronology rollback');
  if(identities.has(e.witness_id)&&identities.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent checkpoint succession witness re-key');
  let s;try{s=JSON.parse(c.successionBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed upstream checkpoint succession');}
  if(!Array.isArray(s)||s.length!==e.succession_sequence||
   s.length<prevSuccession.length||
   prevSuccession.some((old,j)=>JSON.stringify(old)!==JSON.stringify(s[j])))
   throw Error('Historical checkpoint succession fork or rollback');
  let continuity;try{
   continuity=JSON.parse(c.successionContexts.at(-1).continuityBytes.toString('utf8')).entries;
  }catch{throw Error('Missing underlying witness continuity');}
  if(!Array.isArray(continuity)||continuity.length!==e.continuity_sequence||
   continuity.length<prevContinuity.length||
   prevContinuity.some((old,j)=>JSON.stringify(old)!==JSON.stringify(continuity[j])))
   throw Error('Historical witness continuity fork or rollback');
  let ledger;try{
   ledger=JSON.parse(c.successionContexts.at(-1).continuityContexts.at(-1)
    .ledgerBytes.toString('utf8')).entries;
  }catch{throw Error('Missing underlying transition ledger');}
  if(!Array.isArray(ledger)||ledger.length!==e.ledger_sequence||
   ledger.length<prevLedger.length||
   prevLedger.some((old,j)=>JSON.stringify(old)!==JSON.stringify(ledger[j])))
   throw Error('Historical transition ledger fork or rollback');
  const checked=verifyWitness(c.successionBytes,c.successionContexts,
   {sequence:e.succession_floor_sequence,head:e.succession_floor_sha256},
   {sequence:e.continuity_sequence,head:e.continuity_head_sha256},
   {sequence:e.ledger_sequence,head:e.ledger_head_sha256},
   now,c.observationBytes,c.witnessTrust,[...ids,...spent],
   c.spentCheckpoints||[]);
  if(checked.observation_id!==e.observation_id||
   checked.witness_id!==e.witness_id||
   checked.succession_sha256!==e.succession_sha256||
   checked.succession_sequence!==e.succession_sequence||
   checked.succession_head_sha256!==e.succession_head_sha256||
   checked.succession_floor_sequence!==e.succession_floor_sequence||
   checked.succession_floor_sha256!==e.succession_floor_sha256||
   checked.continuity_sequence!==e.continuity_sequence||
   checked.continuity_head_sha256!==e.continuity_head_sha256||
   checked.ledger_sequence!==e.ledger_sequence||
   checked.ledger_head_sha256!==e.ledger_head_sha256||
   checked.latest_candidate_root_spki_sha256!==e.latest_candidate_root_spki_sha256)
   throw Error('Signed checkpoint witness conflicts with historical lineage record');
  ids.add(e.observation_id);envelopes.add(e.observation_sha256);
  identities.set(e.witness_id,e.witness_spki_sha256);
  prevHash=e.entry_sha256;prevTime=timestamp;last=e;
  prevSuccession=s;prevContinuity=continuity;prevLedger=ledger;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Witness lineage rollback or divergent external floor');
 if(last.succession_sequence!==latestSuccessionPin.sequence||
 last.succession_head_sha256!==latestSuccessionPin.head||
 last.continuity_sequence!==latestContinuityPin.sequence||
 last.continuity_head_sha256!==latestContinuityPin.head||
 last.ledger_sequence!==latestLedgerPin.sequence||
 last.ledger_head_sha256!==latestLedgerPin.head)
 throw Error('Witness lineage split-view versus externally pinned latest heads');
 return {schema:'palaco.citadel.atelier.checkpoint-succession-witness-lineage-verification/1',
  result:'PINNED_CHECKPOINT_SUCCESSION_WITNESS_LINEAGE_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:prevHash,observation_count:ids.size,
  succession_sequence:last.succession_sequence,
  succession_head_sha256:last.succession_head_sha256,
  continuity_sequence:last.continuity_sequence,
  continuity_head_sha256:last.continuity_head_sha256,
  ledger_sequence:last.ledger_sequence,ledger_head_sha256:last.ledger_head_sha256,
  latest_candidate_root_spki_sha256:last.latest_candidate_root_spki_sha256,
  root_activated:false,transfer_performed:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline proof review using caller supplied external pins, time and replay list; actual custody, independence, revocation freshness and GO remain unproven'};
}
module.exports={entryFor,entryHash,verifyLineage};
