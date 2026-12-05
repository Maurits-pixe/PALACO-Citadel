'use strict';
// v7.23 — offline read-only succession ledger, with externally pinned exact history.
// An entry is evidence of three signatures for review only, never an activated root.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyTransition}=require('./github-witness-root-transition.cjs');
const HEX=/^[a-f0-9]{64}$/;
const KEYS=['schema','sequence','transition_id','transition_sha256',
 'previous_root_spki_sha256','successor_root_spki_sha256',
 'previous_roster_sha256','successor_roster_sha256',
 'previous_entry_sha256','entry_sha256','decision','publication','release_approved'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function entryHash(e){
 const {entry_sha256,...body}=e;
 return sha(canonical(body));
}
function entryFor(verified,transitionBytes,sequence,prior){
 if(!Buffer.isBuffer(transitionBytes)||sha(transitionBytes).length!==64)
 throw Error('Original transition bytes required');
 const e={schema:'palaco.citadel.atelier.root-succession-evidence-entry/1',
  sequence,transition_id:verified.transition_id,
  transition_sha256:sha(transitionBytes),
  previous_root_spki_sha256:verified.signer_pins[0],
  successor_root_spki_sha256:verified.signer_pins[1],
  previous_roster_sha256:verified.previous_head,
  successor_roster_sha256:verified.successor_head,
  previous_entry_sha256:prior,decision:'HOLD',publication:'DENY',
  release_approved:false};
 e.entry_sha256=entryHash(e);
 return e;
}
function checkEntry(e,i,prior){
 if(!exact(e,KEYS)||e.schema!=='palaco.citadel.atelier.root-succession-evidence-entry/1'||
 e.sequence!==i+1||e.previous_entry_sha256!==prior||
 ['transition_id','transition_sha256','previous_root_spki_sha256',
 'successor_root_spki_sha256','previous_roster_sha256','successor_roster_sha256',
 'entry_sha256'].some(k=>!HEX.test(e[k]||''))||
 e.previous_root_spki_sha256===e.successor_root_spki_sha256||
 e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
 e.entry_sha256!==entryHash(e))
 throw Error('Invalid or reordered root succession ledger entry');
}
function verifyLedger(ledgerBytes,contexts,floor,now){
 if(!Buffer.isBuffer(ledgerBytes)||ledgerBytes.length<1||ledgerBytes.length>300000||
 !floor||!Number.isSafeInteger(floor.sequence)||floor.sequence<1||
 !HEX.test(floor.head||'')||!Number.isSafeInteger(now)||now<0)
 throw Error('Canonical ledger and independently pinned nonzero floor required');
 let ledger;try{ledger=JSON.parse(ledgerBytes.toString('utf8'));}
 catch{throw Error('Malformed root succession ledger');}
 if(!ledgerBytes.equals(canonical(ledger))||
 !exact(ledger,['schema','repository','entries','decision','publication','release_approved'])||
 ledger.schema!=='palaco.citadel.atelier.root-succession-ledger/1'||
 ledger.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(ledger.entries)||ledger.entries.length<1||ledger.entries.length>200||
 ledger.decision!=='HOLD'||ledger.publication!=='DENY'||
 ledger.release_approved!==false||
 !Array.isArray(contexts)||contexts.length!==ledger.entries.length)
 throw Error('Malformed, unauthorized or incomplete root succession ledger');
 const ids=new Set(),oldRoots=new Set(),newRoots=new Set();let prior=null,previous=null;
 for(let i=0;i<ledger.entries.length;i++){
  const e=ledger.entries[i],c=contexts[i];
  checkEntry(e,i,prior);
  if(ids.has(e.transition_id)||oldRoots.has(e.previous_root_spki_sha256)||
  newRoots.has(e.successor_root_spki_sha256)||
  oldRoots.has(e.successor_root_spki_sha256))
  throw Error('Replay or conflicting successor root in succession history');
  if(previous&&(e.previous_root_spki_sha256!==previous.successor_root_spki_sha256||
   e.previous_roster_sha256!==previous.successor_roster_sha256))
  throw Error('Noncontiguous root lineage or competing successor');
  if(!c||!Buffer.isBuffer(c.transitionBytes)||sha(c.transitionBytes)!==e.transition_sha256)
   throw Error('Missing or mismatched original signed transition evidence');
  const r=verifyTransition(c.previousBytes,c.successorBytes,c.previousTrust,c.successorTrust,
   c.previousFloor,c.successorFloor,c.witnessTrust,c.transitionBytes,now,
   [...ids,...(c.externallySpentTransitionIds||[])]);
  if(r.transition_id!==e.transition_id||r.previous_head!==e.previous_roster_sha256||
   r.successor_head!==e.successor_roster_sha256||
   r.signer_pins[0]!==e.previous_root_spki_sha256||
   r.signer_pins[1]!==e.successor_root_spki_sha256)
  throw Error('Signed transition does not match ledger entry');
  ids.add(e.transition_id);oldRoots.add(e.previous_root_spki_sha256);
  newRoots.add(e.successor_root_spki_sha256);
  previous=e;prior=e.entry_sha256;
 }
 if(ledger.entries.length<floor.sequence||
 ledger.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Succession evidence ledger rollback or divergent external pin');
 return {schema:'palaco.citadel.atelier.root-succession-ledger-verification/1',
  result:'PINNED_ROOT_SUCCESSION_HISTORY_VERIFIED_FOR_REVIEW_ONLY',
  sequence:ledger.entries.length,head:prior,transition_ids:[...ids],
  transition_authorized:false,root_activated:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Complete offline witness-root proof replay and exact externally pinned ledger continuity; no root activation, independent external storage, or release authority'};
}
module.exports={verifyLedger,entryFor,entryHash};
