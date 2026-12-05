'use strict';
// v7.37 — append-only continuity of v7.36 transition-ledger witnesses.
// Re-verifies every original Ed25519 witness and the full signed transition chain.
// No root activation, trust-anchor publication, or operational authorization.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitness}=require('./github-attester-transition-ledger-witness.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','observation_id',
 'observation_sha256','witness_id','witness_spki_sha256','ledger_sha256',
 'ledger_sequence','ledger_head_sha256','minimum_sequence','minimum_head_sha256',
 'initial_root_spki_sha256','latest_candidate_root_spki_sha256',
 'observed_at','decision','publication','release_approved'];
const exact=(x,f)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...f].sort());
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,observationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(observationBytes)||!trust||!HEX.test(trust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original transition witness and independently pinned key required');
 let p;try{p=JSON.parse(observationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original transition witness');}
 const e={schema:'palaco.citadel.atelier.attester-transition-witness-continuity-entry/1',
  sequence,previous_sha256:previous,observation_id:verified.observation_id,
  observation_sha256:sha(observationBytes),
  witness_id:verified.witness_id,witness_spki_sha256:trust.spkiSha256,
  ledger_sha256:verified.ledger_sha256,ledger_sequence:verified.ledger_sequence,
  ledger_head_sha256:verified.ledger_head_sha256,
  minimum_sequence:verified.minimum_sequence,
  minimum_head_sha256:verified.minimum_head_sha256,
  initial_root_spki_sha256:verified.initial_root_spki_sha256,
  latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
  observed_at:p.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyContinuity(bytes,contexts,floor,latestLedgerPin,now,spent=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!floor||
 !Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !latestLedgerPin||!Number.isSafeInteger(latestLedgerPin.sequence)||
 latestLedgerPin.sequence<1||!HEX.test(latestLedgerPin.head||'')||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spent)||
 spent.some(x=>!HEX.test(x))||new Set(spent).size!==spent.length)
 throw Error('Independent nonzero witness continuity floor and exact latest ledger pin required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed attester transition witness continuity');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.attester-transition-witness-continuity/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized transition witness continuity');
 const ids=new Set(),envelopes=new Set(),identityPins=new Map();
 let previousHash=null,previousTime=-1,previousLedger=[],last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.attester-transition-witness-continuity-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previousHash||
   ['entry_sha256','observation_id','observation_sha256','witness_spki_sha256',
    'ledger_sha256','ledger_head_sha256','minimum_head_sha256',
    'initial_root_spki_sha256','latest_candidate_root_spki_sha256']
    .some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.witness_id||'')||
   !Number.isSafeInteger(e.ledger_sequence)||e.ledger_sequence<1||
   !Number.isSafeInteger(e.minimum_sequence)||e.minimum_sequence<1||
   e.minimum_sequence>e.ledger_sequence||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
   e.entry_sha256!==entryHash(e))
   throw Error('Broken transition witness record hash or unauthorized authority');
  if(ids.has(e.observation_id)||envelopes.has(e.observation_sha256)||
   spent.includes(e.observation_id))
   throw Error('Replayed or externally spent transition witness observation');
  if(!c||!Buffer.isBuffer(c.observationBytes)||
   sha(c.observationBytes)!==e.observation_sha256||
   !Buffer.isBuffer(c.ledgerBytes)||!Array.isArray(c.transitionContexts)||
   !c.witnessTrust||c.witnessTrust.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing original transition witness evidence or pinned signer');
  let payload;try{payload=JSON.parse(c.observationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed transition witness observation');}
  if(payload?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Inconsistent signed transition witness chronology');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Transition witness chronology rolled back');
  if(identityPins.has(e.witness_id)&&identityPins.get(e.witness_id)!==e.witness_spki_sha256)
   throw Error('Silent transition witness key substitution');
  let ledger;try{ledger=JSON.parse(c.ledgerBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed original attester transition ledger');}
  if(!Array.isArray(ledger)||ledger.length!==e.ledger_sequence||
   ledger.length<previousLedger.length||
   previousLedger.some((old,j)=>JSON.stringify(old)!==JSON.stringify(ledger[j])))
   throw Error('Transition ledger fork, conflicting head or rollback');
  if(c.transitionContexts.length!==ledger.length)
   throw Error('Missing signed transition provenance contexts');
  const checked=verifyWitness(c.ledgerBytes,c.transitionContexts,
   {sequence:e.minimum_sequence,head:e.minimum_head_sha256},
   now,c.observationBytes,c.witnessTrust,[...ids,...spent],
   c.spentTransitions||[]);
  if(checked.observation_id!==e.observation_id||
   checked.witness_id!==e.witness_id||
   checked.ledger_sha256!==e.ledger_sha256||
   checked.ledger_sequence!==e.ledger_sequence||
   checked.ledger_head_sha256!==e.ledger_head_sha256||
   checked.minimum_sequence!==e.minimum_sequence||
   checked.minimum_head_sha256!==e.minimum_head_sha256||
   checked.initial_root_spki_sha256!==e.initial_root_spki_sha256||
   checked.latest_candidate_root_spki_sha256!==e.latest_candidate_root_spki_sha256)
   throw Error('Signed transition witness contradicts history entry');
  ids.add(e.observation_id);envelopes.add(e.observation_sha256);
  identityPins.set(e.witness_id,e.witness_spki_sha256);
  previousHash=e.entry_sha256;previousTime=observed;previousLedger=ledger;last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Witness continuity rollback or divergent external floor');
 if(last.ledger_sequence!==latestLedgerPin.sequence||
 last.ledger_head_sha256!==latestLedgerPin.head)
 throw Error('Transition witness continuity split-view versus externally pinned latest ledger');
 return {schema:'palaco.citadel.atelier.attester-transition-witness-continuity-verification/1',
  result:'PINNED_ATTESTER_TRANSITION_WITNESS_CONTINUITY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previousHash,observation_count:ids.size,
  ledger_sequence:last.ledger_sequence,ledger_head_sha256:last.ledger_head_sha256,
  latest_candidate_root_spki_sha256:last.latest_candidate_root_spki_sha256,
  successor_root_activated:false,transition_authorized:false,
  actual_independence_proven:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Historical signed observations are reverified only against externally supplied pins; independent operations, custody, revocation freshness and root authorization remain unproven'};
}
module.exports={entryFor,entryHash,verifyContinuity};
