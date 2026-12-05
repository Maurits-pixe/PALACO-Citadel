'use strict';
// v7.35 — read-only chained attester trust-root transition proposals.
// Every original triple-signed v7.34 proposal and full signed roster history
// is independently reverified. A valid chain NEVER activates successor roots.
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyTransition}=require('./github-attester-root-transition.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const KEYS=['schema','sequence','previous_sha256','entry_sha256','transition_id',
 'transition_sha256','previous_root_spki_sha256','successor_root_spki_sha256',
 'previous_roster_sequence','previous_roster_sha256',
 'successor_roster_sequence','successor_roster_sha256',
 'witness_spki_sha256','issued_at','expires_at',
 'decision','publication','release_approved'];
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function entryHash(x){const {entry_sha256,...data}=x;return sha(canonical(data));}
function entryFor(verified,transitionBytes,sequence,previous){
 if(!Buffer.isBuffer(transitionBytes)||!Number.isSafeInteger(sequence)||sequence<1||
 !(previous===null||HEX.test(previous||'')))
 throw Error('Original attester root-transition evidence and predecessor hash required');
 let p;try{p=JSON.parse(transitionBytes.toString('utf8')).payload;}
 catch{throw Error('Malformed source transition payload');}
 const e={schema:'palaco.citadel.atelier.attester-root-transition-ledger-entry/1',
  sequence,previous_sha256:previous,transition_id:verified.transition_id,
  transition_sha256:sha(transitionBytes),
  previous_root_spki_sha256:p.previous_root_spki_sha256,
  successor_root_spki_sha256:p.successor_root_spki_sha256,
  previous_roster_sequence:p.previous_roster_sequence,
  previous_roster_sha256:verified.previous_head,
  successor_roster_sequence:p.successor_roster_sequence,
  successor_roster_sha256:verified.successor_head,
  witness_spki_sha256:p.witness_spki_sha256,
  issued_at:p.issued_at,expires_at:p.expires_at,
  decision:'HOLD',publication:'DENY',release_approved:false};
 e.entry_sha256=entryHash(e);return e;
}
function verifyLedger(bytes,contexts,floor,now,spent=[]){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>500000||
 !Array.isArray(contexts)||!floor||
 !Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spent)||
 spent.some(x=>!HEX.test(x))||new Set(spent).size!==spent.length)
 throw Error('Independent nonzero attester root-transition ledger floor required');
 let doc;try{doc=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed attester transition ledger');}
 if(!bytes.equals(canonical(doc))||
 !exact(doc,['schema','repository','entries','decision','publication','release_approved'])||
 doc.schema!=='palaco.citadel.atelier.attester-root-transition-ledger/1'||
 doc.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Array.isArray(doc.entries)||doc.entries.length<1||doc.entries.length>200||
 doc.entries.length!==contexts.length||doc.decision!=='HOLD'||
 doc.publication!=='DENY'||doc.release_approved!==false)
 throw Error('Noncanonical or unauthorized attester transition ledger');
 const ids=new Set(),proofs=new Set(),successors=new Set(),sources=new Map(),usedRoots=new Set();
 let previousHash=null,previousSuccessor=null,previousRoster=null,issuedAt=-1,last=null;
 for(let i=0;i<doc.entries.length;i++){
  const e=doc.entries[i],c=contexts[i];
  if(!exact(e,KEYS)||e.schema!=='palaco.citadel.atelier.attester-root-transition-ledger-entry/1'||
   e.sequence!==i+1||e.previous_sha256!==previousHash||
   ['entry_sha256','transition_id','transition_sha256','previous_root_spki_sha256',
    'successor_root_spki_sha256','previous_roster_sha256',
    'successor_roster_sha256','witness_spki_sha256'].some(k=>!HEX.test(e[k]||''))||
   !Number.isSafeInteger(e.previous_roster_sequence)||e.previous_roster_sequence<1||
   !Number.isSafeInteger(e.successor_roster_sequence)||e.successor_roster_sequence!==1||
   e.decision!=='HOLD'||e.publication!=='DENY'||e.release_approved!==false||
   e.entry_sha256!==entryHash(e))
   throw Error('Invalid attester transition ledger entry or hash link');
  if(ids.has(e.transition_id)||proofs.has(e.transition_sha256)||
   spent.includes(e.transition_id))
   throw Error('Replayed or externally spent attester root transition');
  if(sources.has(e.previous_root_spki_sha256)||
   successors.has(e.successor_root_spki_sha256)||
   usedRoots.has(e.successor_root_spki_sha256))
   throw Error('Competing attester successor, cycle or reused root');
  if(e.previous_root_spki_sha256===e.successor_root_spki_sha256)
   throw Error('Root transition cannot be self-signed');
  if(previousSuccessor!==null&&
   (e.previous_root_spki_sha256!==previousSuccessor||
    e.previous_roster_sha256!==previousRoster||
    e.previous_roster_sequence!==1))
   throw Error('Attester transition lineage fork or incompatible successor handoff');
  if(!c||!Buffer.isBuffer(c.transitionBytes)||
   sha(c.transitionBytes)!==e.transition_sha256||
   !Array.isArray(c.previousBytes)||!Array.isArray(c.successorBytes)||
   !c.previousRoot||!c.successorRoot||!c.rosterWitness||!c.independentWitness||
   c.previousRoot.spkiSha256!==e.previous_root_spki_sha256||
   c.successorRoot.spkiSha256!==e.successor_root_spki_sha256||
   c.independentWitness.spkiSha256!==e.witness_spki_sha256)
   throw Error('Missing externally pinned original transition evidence');
  let payload;try{payload=JSON.parse(c.transitionBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed attester transition');}
  if(payload?.issued_at!==e.issued_at||payload?.expires_at!==e.expires_at||
   typeof e.issued_at!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(e.issued_at)||
   !Number.isFinite(Date.parse(e.issued_at))||Date.parse(e.issued_at)<issuedAt)
   throw Error('Attester transition chronology rolled back');
  const verified=verifyTransition(c.previousBytes,c.successorBytes,c.previousRoot,
   c.successorRoot,c.rosterWitness,c.independentWitness,
   c.previousFloor,c.previousLatestPin,c.successorFloor,c.successorLatestPin,
   c.transitionBytes,now,[...spent,...ids]);
  if(verified.transition_id!==e.transition_id||
   verified.previous_head!==e.previous_roster_sha256||
   verified.successor_head!==e.successor_roster_sha256||
   verified.signer_pins[0]!==e.previous_root_spki_sha256||
   verified.signer_pins[1]!==e.successor_root_spki_sha256||
   verified.signer_pins[2]!==e.witness_spki_sha256||
   payload.previous_roster_sequence!==e.previous_roster_sequence||
   payload.successor_roster_sequence!==e.successor_roster_sequence)
   throw Error('Signed attester transition mismatches ledger record');
  // Root transition evidence must not change immutable membership or revocations;
  // v7.34 already proves exact equality for this specific edge.
  sources.set(e.previous_root_spki_sha256,e.successor_root_spki_sha256);
  usedRoots.add(e.previous_root_spki_sha256);
  successors.add(e.successor_root_spki_sha256);
  ids.add(e.transition_id);proofs.add(e.transition_sha256);
  previousHash=e.entry_sha256;previousSuccessor=e.successor_root_spki_sha256;
  previousRoster=e.successor_roster_sha256;issuedAt=Date.parse(e.issued_at);last=e;
 }
 if(doc.entries.length<floor.sequence||
 doc.entries[floor.sequence-1].entry_sha256!==floor.head)
 throw Error('Attester transition ledger rollback or divergent external floor');
 return {schema:'palaco.citadel.atelier.attester-root-transition-ledger-verification/1',
  result:'PINNED_ATTESTER_ROOT_TRANSITION_LEDGER_VERIFIED_FOR_REVIEW_ONLY',
  sequence:doc.entries.length,head:previousHash,transition_ids:[...ids],
  initial_root_spki_sha256:doc.entries[0].previous_root_spki_sha256,
  latest_candidate_root_spki_sha256:last.successor_root_spki_sha256,
  permanent_revocations_preserved:true,transition_authorized:false,
  successor_root_activated:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Every triple-signed transition was reverified and linked; external independence, root activation, remote custody and release remain unproven'};
}
module.exports={entryFor,entryHash,verifyLedger};
