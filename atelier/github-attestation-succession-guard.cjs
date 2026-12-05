'use strict';
// v7.32 — immutable succession chain over signed v7.31 checkpoint attestations.
// Read-only: every original signature and underlying proof is reverified.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyAttestation}=require('./github-checkpoint-continuity-attestation.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','attestation_id',
 'attestation_sha256','attester_id','attester_spki_sha256','continuity_sha256',
 'continuity_sequence','continuity_head_sha256','lineage_sequence',
 'lineage_head_sha256','roster_sequence','roster_sha256',
 'observed_at','decision','publication','release_approved'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function entryHash(e){const {entry_sha256,...body}=e;return sha(canonical(body));}
function entryFor(verified,attestationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(attestationBytes)||!trust||!HEX.test(trust.spkiSha256||'')||
 !Number.isSafeInteger(sequence)||sequence<1||!(previous===null||HEX.test(previous||'')))
 throw Error('Original attestation and external signer pin required');
 let p;try{p=JSON.parse(attestationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original attestation');}
 const e={schema:'palaco.citadel.atelier.checkpoint-attestation-succession-entry/1',
  sequence,previous_sha256:previous,attestation_id:verified.attestation_id,
  attestation_sha256:sha(attestationBytes),attester_id:verified.attester_id,
  attester_spki_sha256:trust.spkiSha256,
  continuity_sha256:verified.continuity_sha256,
  continuity_sequence:verified.continuity_sequence,
  continuity_head_sha256:verified.continuity_head_sha256,
  lineage_sequence:p.lineage_sequence,lineage_head_sha256:p.lineage_head_sha256,
  roster_sequence:p.roster_sequence,roster_sha256:p.roster_sha256,
  observed_at:p.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifySuccession(bytes,contexts,floor,latestContinuityPin,
 latestLineagePin,latestRosterPin,now,spent=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!floor||
 !Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !latestContinuityPin||!Number.isSafeInteger(latestContinuityPin.sequence)||
 latestContinuityPin.sequence<1||!HEX.test(latestContinuityPin.head||'')||
 !latestLineagePin||!Number.isSafeInteger(latestLineagePin.sequence)||
 latestLineagePin.sequence<1||!HEX.test(latestLineagePin.head||'')||
 !latestRosterPin||!Number.isSafeInteger(latestRosterPin.sequence)||
 latestRosterPin.sequence<1||!HEX.test(latestRosterPin.head||'')||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spent)||spent.some(v=>!HEX.test(v))||
 new Set(spent).size!==spent.length)
 throw Error('Independently pinned nonzero succession floor and exact latest heads required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed attestation succession JSON');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.checkpoint-attestation-succession/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||doc.decision!=='HOLD'||
 doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized attestation succession');
 const ids=new Set(),envelopes=new Set(),signerKeys=new Map();
 let previous=null,lastTime=-1,last=null,previousHistory=[];
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||e.schema!=='palaco.citadel.atelier.checkpoint-attestation-succession-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previous||
   ['entry_sha256','attestation_id','attestation_sha256','attester_spki_sha256',
    'continuity_sha256','continuity_head_sha256','lineage_head_sha256','roster_sha256']
    .some(k=>!HEX.test(e[k]||''))||
   !ID.test(e.attester_id||'')||
   !Number.isSafeInteger(e.continuity_sequence)||e.continuity_sequence<1||
   !Number.isSafeInteger(e.lineage_sequence)||e.lineage_sequence<1||
   !Number.isSafeInteger(e.roster_sequence)||e.roster_sequence<1||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
   e.entry_sha256!==entryHash(e))
   throw Error('Invalid attestation succession entry, order or authority');
  if(ids.has(e.attestation_id)||envelopes.has(e.attestation_sha256)||
   spent.includes(e.attestation_id))
   throw Error('Replayed or externally spent continuity attestation');
  if(!c||!Buffer.isBuffer(c.attestationBytes)||
   sha(c.attestationBytes)!==e.attestation_sha256||
   !Buffer.isBuffer(c.historyBytes)||!Array.isArray(c.historyContexts)||
   !c.attesterTrust||c.attesterTrust.spkiSha256!==e.attester_spki_sha256)
   throw Error('Missing original signed attestation or pinned signer');
  let payload;try{payload=JSON.parse(c.attestationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed attestation');}
  if(payload?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Inconsistent signed attestation timestamp');
  const observed=Date.parse(e.observed_at);
  if(observed<lastTime)throw Error('Attestation chronology rolled back');
  if(signerKeys.has(e.attester_id)&&signerKeys.get(e.attester_id)!==e.attester_spki_sha256)
   throw Error('Silent attester key substitution');
  let currentHistory;try{currentHistory=JSON.parse(c.historyBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed original continuity history');}
  if(!Array.isArray(currentHistory)||
   currentHistory.length!==e.continuity_sequence||
   currentHistory.length<previousHistory.length||
   previousHistory.some((old,j)=>JSON.stringify(old)!==JSON.stringify(currentHistory[j])))
   throw Error('Checkpoint history fork, truncation or conflicting trust anchor');
  if(c.historyContexts.length!==currentHistory.length)
   throw Error('Missing signed checkpoint history contexts');
  const checked=verifyAttestation(c.historyBytes,c.historyContexts,c.continuityFloor,
   {sequence:e.lineage_sequence,head:e.lineage_head_sha256},
   {sequence:e.roster_sequence,head:e.roster_sha256},now,
   c.attestationBytes,c.attesterTrust,[...ids,...spent],c.spentCheckpointIds||[]);
  if(checked.attestation_id!==e.attestation_id||
   checked.attester_id!==e.attester_id||
   checked.continuity_sha256!==e.continuity_sha256||
   checked.continuity_sequence!==e.continuity_sequence||
   checked.continuity_head_sha256!==e.continuity_head_sha256||
   checked.lineage_head_sha256!==e.lineage_head_sha256||
   checked.roster_sha256!==e.roster_sha256)
   throw Error('Signed attestation does not bind historical succession entry');
  ids.add(e.attestation_id);envelopes.add(e.attestation_sha256);
  signerKeys.set(e.attester_id,e.attester_spki_sha256);
  previous=e.entry_sha256;last=e;lastTime=observed;previousHistory=currentHistory;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Attestation succession rollback or divergent external floor');
 if(last.continuity_sequence!==latestContinuityPin.sequence||
 last.continuity_head_sha256!==latestContinuityPin.head||
 last.lineage_sequence!==latestLineagePin.sequence||
 last.lineage_head_sha256!==latestLineagePin.head||
 last.roster_sequence!==latestRosterPin.sequence||
 last.roster_sha256!==latestRosterPin.head)
 throw Error('Attestation succession split-view versus externally pinned latest anchors');
 return {schema:'palaco.citadel.atelier.checkpoint-attestation-succession-verification/1',
  result:'PINNED_ATTESTATION_SUCCESSION_VERIFIED_FOR_MANUAL_REVIEW_ONLY',
  sequence:doc.entries.length,head:previous,attestation_count:ids.size,
  continuity_sequence:last.continuity_sequence,
  continuity_head_sha256:last.continuity_head_sha256,
  lineage_head_sha256:last.lineage_head_sha256,roster_sha256:last.roster_sha256,
  root_activated:false,remote_custody_proven:false,actual_independence_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline evidence-chain verification against supplied external floors; operational independence, custody, revocation freshness and GO remain unproven'};
}
module.exports={entryFor,entryHash,verifySuccession};
