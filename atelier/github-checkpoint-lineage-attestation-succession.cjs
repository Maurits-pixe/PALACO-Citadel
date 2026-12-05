'use strict';
// v7.43 — read-only append-only succession of original v7.42 attestations.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyAttestation}=require('./github-checkpoint-witness-lineage-attestation.cjs');
const HEX=/^[0-9a-f]{64}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','attestation_id',
 'attestation_sha256','attester_id','attester_spki_sha256','lineage_sha256',
 'lineage_sequence','lineage_head_sha256','lineage_floor_sequence',
 'lineage_floor_sha256','succession_sequence','succession_head_sha256',
 'continuity_sequence','continuity_head_sha256','ledger_sequence',
 'ledger_head_sha256','latest_candidate_root_spki_sha256','observed_at',
 'decision','publication','release_approved'];
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function entryHash(x){const {entry_sha256,...body}=x;return sha(canonical(body));}
function entryFor(verified,attestationBytes,trust,sequence,previous){
 if(!Buffer.isBuffer(attestationBytes)||!verified||!trust||
 !HEX.test(trust.spkiSha256||'')||!Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original signed attestation, key pin and predecessor required');
 let p;try{p=JSON.parse(attestationBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed original lineage attestation');}
 const e={schema:'palaco.citadel.atelier.checkpoint-lineage-attestation-succession-entry/1',
 sequence,previous_sha256:previous,attestation_id:verified.attestation_id,
 attestation_sha256:sha(attestationBytes),attester_id:verified.attester_id,
 attester_spki_sha256:trust.spkiSha256,lineage_sha256:verified.lineage_sha256,
 lineage_sequence:verified.lineage_sequence,lineage_head_sha256:verified.lineage_head_sha256,
 lineage_floor_sequence:verified.lineage_floor_sequence,
 lineage_floor_sha256:verified.lineage_floor_sha256,
 succession_sequence:verified.succession_sequence,
 succession_head_sha256:verified.succession_head_sha256,
 continuity_sequence:verified.continuity_sequence,
 continuity_head_sha256:verified.continuity_head_sha256,
 ledger_sequence:verified.ledger_sequence,
 ledger_head_sha256:verified.ledger_head_sha256,
 latest_candidate_root_spki_sha256:verified.latest_candidate_root_spki_sha256,
 observed_at:p.observed_at,decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifySuccession(bytes,contexts,floor,latestLineagePin,
 latestSuccessionPin,latestContinuityPin,latestLedgerPin,now,spent=[]){
 const pin=x=>x&&Number.isSafeInteger(x.sequence)&&x.sequence>0&&HEX.test(x.head||'');
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!pin(floor)||!pin(latestLineagePin)||
 !pin(latestSuccessionPin)||!pin(latestContinuityPin)||!pin(latestLedgerPin)||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spent)||
 spent.some(x=>!HEX.test(x))||new Set(spent).size!==spent.length)
 throw Error('Independent nonzero attestation succession floor and exact latest lineage heads required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed lineage attestation succession');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.checkpoint-lineage-attestation-succession/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||
 doc.decision!=='HOLD'||doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized lineage attestation succession');
 const ids=new Set(),proofs=new Set(),pins=new Map();
 let previousHash=null,previousTime=-1,previousLineage=[],last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||
   e.schema!=='palaco.citadel.atelier.checkpoint-lineage-attestation-succession-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previousHash||
   ['entry_sha256','attestation_id','attestation_sha256','attester_spki_sha256',
    'lineage_sha256','lineage_head_sha256','lineage_floor_sha256',
    'succession_head_sha256','continuity_head_sha256','ledger_head_sha256',
    'latest_candidate_root_spki_sha256'].some(k=>!HEX.test(e[k]||''))||
   typeof e.attester_id!=='string'||e.attester_id.length<3||
   ['lineage_sequence','lineage_floor_sequence','succession_sequence',
    'continuity_sequence','ledger_sequence'].some(k=>!Number.isSafeInteger(e[k])||e[k]<1)||
   e.lineage_floor_sequence>e.lineage_sequence||
   e.entry_sha256!==entryHash(e)||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false)
   throw Error('Invalid lineage attestation entry, hash or HOLD boundary');
  if(ids.has(e.attestation_id)||proofs.has(e.attestation_sha256)||
   spent.includes(e.attestation_id))
   throw Error('Replayed or externally spent lineage attestation');
  if(!c||!Buffer.isBuffer(c.attestationBytes)||
   sha(c.attestationBytes)!==e.attestation_sha256||
   !Buffer.isBuffer(c.lineageBytes)||!Array.isArray(c.lineageContexts)||
   c.lineageContexts.length!==e.lineage_sequence||
   !c.attesterTrust||c.attesterTrust.spkiSha256!==e.attester_spki_sha256)
   throw Error('Missing original signed lineage attestation or external signer pin');
  let payload;try{payload=JSON.parse(c.attestationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed original signed attestation');}
  if(payload?.observed_at!==e.observed_at||
   typeof e.observed_at!=='string'||
   !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.observed_at)||
   !Number.isFinite(Date.parse(e.observed_at)))
   throw Error('Signed lineage attestation timestamp mismatch');
  const observed=Date.parse(e.observed_at);
  if(observed<previousTime)throw Error('Lineage attestation chronology rollback');
  if(pins.has(e.attester_id)&&pins.get(e.attester_id)!==e.attester_spki_sha256)
   throw Error('Silent lineage attestor key substitution');
  let lineage;try{lineage=JSON.parse(c.lineageBytes.toString('utf8')).entries;}
  catch{throw Error('Malformed historical witness lineage');}
  if(!Array.isArray(lineage)||lineage.length!==e.lineage_sequence||
   lineage.length<previousLineage.length||
   previousLineage.some((old,j)=>JSON.stringify(old)!==JSON.stringify(lineage[j])))
   throw Error('Lineage fork, divergent checkpoint history or rollback');
  const v=verifyAttestation(c.lineageBytes,c.lineageContexts,
   {sequence:e.lineage_floor_sequence,head:e.lineage_floor_sha256},
   {sequence:e.succession_sequence,head:e.succession_head_sha256},
   {sequence:e.continuity_sequence,head:e.continuity_head_sha256},
   {sequence:e.ledger_sequence,head:e.ledger_head_sha256},
   now,c.attestationBytes,c.attesterTrust,[...ids,...spent],c.spentWitnesses||[]);
  for(const [prop,field] of [
   ['attestation_id','attestation_id'],['attester_id','attester_id'],
   ['lineage_sha256','lineage_sha256'],['lineage_sequence','lineage_sequence'],
   ['lineage_head_sha256','lineage_head_sha256'],
   ['lineage_floor_sequence','lineage_floor_sequence'],
   ['lineage_floor_sha256','lineage_floor_sha256'],
   ['succession_sequence','succession_sequence'],
   ['succession_head_sha256','succession_head_sha256'],
   ['continuity_sequence','continuity_sequence'],
   ['continuity_head_sha256','continuity_head_sha256'],
   ['ledger_sequence','ledger_sequence'],['ledger_head_sha256','ledger_head_sha256'],
   ['latest_candidate_root_spki_sha256','latest_candidate_root_spki_sha256']])
   if(v[prop]!==e[field])throw Error('Signed lineage attestation contradicts history');
  ids.add(e.attestation_id);proofs.add(e.attestation_sha256);
  pins.set(e.attester_id,e.attester_spki_sha256);
  previousHash=e.entry_sha256;previousTime=observed;previousLineage=lineage;last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Lineage attestation succession rollback or divergent external floor');
 for(const [field,pinValue] of [
  ['lineage',latestLineagePin],['succession',latestSuccessionPin],
  ['continuity',latestContinuityPin],['ledger',latestLedgerPin]])
  if(last[field+'_sequence']!==pinValue.sequence||
   last[field+'_head_sha256']!==pinValue.head)
   throw Error('Lineage attestation succession split-view versus external latest '+field+' pin');
 return {schema:'palaco.citadel.atelier.checkpoint-lineage-attestation-succession-verification/1',
 result:'PINNED_CHECKPOINT_LINEAGE_ATTESTATION_SUCCESSION_VERIFIED_FOR_REVIEW_ONLY',
 sequence:doc.entries.length,head:previousHash,attestation_count:ids.size,
 lineage_sequence:last.lineage_sequence,lineage_head_sha256:last.lineage_head_sha256,
 succession_sequence:last.succession_sequence,succession_head_sha256:last.succession_head_sha256,
 continuity_sequence:last.continuity_sequence,continuity_head_sha256:last.continuity_head_sha256,
 ledger_sequence:last.ledger_sequence,ledger_head_sha256:last.ledger_head_sha256,
 latest_candidate_root_spki_sha256:last.latest_candidate_root_spki_sha256,
 root_activated:false,transfer_performed:false,
 actual_independence_proven:false,remote_custody_proven:false,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
 limitation:'Full original signatures checked against caller-supplied external anchors; independent custody, current revocation status and GO remain unproven'};
}
module.exports={entryFor,entryHash,verifySuccession};
