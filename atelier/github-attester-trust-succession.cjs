'use strict';
// v7.33 — independently co-signed attester trust history with permanent revocation.
// This is an offline read-only trust review, NOT key issuance or authorization.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifySuccession}=require('./github-attestation-succession-guard.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-ATTESTER-TRUST-SUCCESSION-V1\n';
const FIELDS=['schema','repository','sequence','previous_sha256','root_signer_id',
 'independent_witness_id','archive_operator_domain','entries',
 'decision','publication','release_approved'];
const KEYS=['attester_id','spki_sha256','public_key_pem','operator_domain','status'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function keyCheck(t,idField){
 if(!t||!ID.test(t[idField]||'')||!ID.test(t.operatorDomain||'')||
 !HEX.test(t.spkiSha256||'')||t.status!=='ACTIVE')
 throw Error('Missing externally pinned active signing authority');
 let k;try{
  k=crypto.createPublicKey(t.publicKeyPem);
  if(k.asymmetricKeyType!=='ed25519'||
   sha(k.export({type:'spki',format:'der'}))!==t.spkiSha256)
   throw Error('Signer SPKI hash mismatch');
 }catch(e){throw Error('Untrusted signed attester roster authority: '+e.message);}
 return k;
}
function verifySignature(encoded,key,payload,role){
 if(typeof encoded!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(encoded))
 throw Error('Invalid co-signed attester roster signature encoding');
 const sig=Buffer.from(encoded,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==encoded||
 !crypto.verify(null,Buffer.concat([
  Buffer.from(DOMAIN+role+'\n'),canonical(payload)]),key,sig))
 throw Error('Invalid attester roster Ed25519 signature: '+role);
}
function decode(bytes,root,witness){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>150000)
 throw Error('Missing or oversized signed attester roster');
 const rkey=keyCheck(root,'signerId'),wkey=keyCheck(witness,'witnessId');
 if(root.spkiSha256===witness.spkiSha256||
 root.operatorDomain===witness.operatorDomain||
 !ID.test(root.archiveOperatorDomain||'')||
 root.operatorDomain===root.archiveOperatorDomain||
 witness.operatorDomain===root.archiveOperatorDomain)
 throw Error('Attester roster root and witness roles overlap');
 let e;try{e=JSON.parse(bytes.toString('utf8'));}
 catch{throw Error('Malformed signed attester roster');}
 if(!bytes.equals(canonical(e))||
 !exact(e,['payload','root_signature','witness_signature'])||
 !exact(e.payload,FIELDS))
 throw Error('Noncanonical signed attester roster');
 const p=e.payload;
 if(p.schema!=='palaco.citadel.atelier.attester-trust-roster/1'||
 p.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Number.isSafeInteger(p.sequence)||p.sequence<1||
 !(p.previous_sha256===null||HEX.test(p.previous_sha256||''))||
 p.root_signer_id!==root.signerId||
 p.independent_witness_id!==witness.witnessId||
 p.archive_operator_domain!==root.archiveOperatorDomain||
 p.decision!=='HOLD'||p.publication!=='DENY'||p.release_approved!==false||
 !Array.isArray(p.entries)||p.entries.length<1||p.entries.length>200)
 throw Error('Invalid attester trust roster contract or authority');
 const ids=new Set(),pins=new Set();
 for(const x of p.entries){
  if(!exact(x,KEYS)||!ID.test(x.attester_id||'')||
   !ID.test(x.operator_domain||'')||
   !HEX.test(x.spki_sha256||'')||
   !['ACTIVE','REVOKED'].includes(x.status)||
   [root.operatorDomain,witness.operatorDomain,root.archiveOperatorDomain].includes(x.operator_domain)||
   [root.spkiSha256,witness.spkiSha256].includes(x.spki_sha256)||
   ids.has(x.attester_id)||pins.has(x.spki_sha256))
   throw Error('Invalid, duplicate or conflicted attester identity');
  let pub;try{
   pub=crypto.createPublicKey(x.public_key_pem);
   if(pub.asymmetricKeyType!=='ed25519'||
    sha(pub.export({type:'spki',format:'der'}))!==x.spki_sha256)
    throw Error('Attester public key mismatch');
  }catch{throw Error('Invalid attester public key or SPKI pin');}
  ids.add(x.attester_id);pins.add(x.spki_sha256);
 }
 verifySignature(e.root_signature,rkey,p,'ROOT');
 verifySignature(e.witness_signature,wkey,p,'WITNESS');
 return p;
}
function verifyRosterChain(rosters,root,witness,floor,latestPin){
 if(!Array.isArray(rosters)||rosters.length<1||rosters.length>200||
 !floor||!Number.isSafeInteger(floor.sequence)||floor.sequence<1||!HEX.test(floor.head||'')||
 !latestPin||!Number.isSafeInteger(latestPin.sequence)||latestPin.sequence<1||
 !HEX.test(latestPin.head||'')||latestPin.sequence!==rosters.length||
 !Buffer.isBuffer(rosters.at(-1))||sha(rosters.at(-1))!==latestPin.head)
 throw Error('Independent attester roster floor and exact latest pin required');
 let prev=null,prior=null;
 const hashes=[];let current=null;
 for(let i=0;i<rosters.length;i++){
  const p=decode(rosters[i],root,witness),head=sha(rosters[i]);
  if(p.sequence!==i+1||p.previous_sha256!==prev)
   throw Error('Attester roster chain fork, gap or rollback');
  if(prior){
   if(p.entries.length<prior.entries.length||
    p.archive_operator_domain!==prior.archive_operator_domain)
    throw Error('Attester trust history cannot shrink or change custody');
   for(let j=0;j<prior.entries.length;j++){
    const a=prior.entries[j],b=p.entries[j];
    if(!b||a.attester_id!==b.attester_id||
     a.spki_sha256!==b.spki_sha256||
     a.public_key_pem!==b.public_key_pem||
     a.operator_domain!==b.operator_domain||
     (a.status==='REVOKED'&&b.status!=='REVOKED'))
     throw Error('Attester key, identity or permanent revocation history rewritten');
   }
  }
  hashes.push(head);prev=head;prior=p;current=p;
 }
 if(hashes.length<floor.sequence||hashes[floor.sequence-1]!==floor.head)
 throw Error('Attester trust roster rolled back beneath independent minimum');
 return {sequence:rosters.length,head:prev,entries:current.entries,
  decision:'HOLD',publication:'DENY',release_approved:false};
}
function verifyWithTrust(successionBytes,contexts,successionFloor,latestContinuityPin,
 latestLineagePin,latestRosterPin,now,rosters,root,witness,rosterFloor,
 latestAttesterRosterPin,spent=[]){
 const checked=verifySuccession(successionBytes,contexts,successionFloor,
  latestContinuityPin,latestLineagePin,latestRosterPin,now,spent);
 const trusted=verifyRosterChain(rosters,root,witness,rosterFloor,latestAttesterRosterPin);
 const assigned=new Map();
 for(const c of contexts){
  if(!c||!c.attesterTrust||!Buffer.isBuffer(c.attestationBytes))
   throw Error('Missing attestation trust context');
  let p;try{p=JSON.parse(c.attestationBytes.toString('utf8')).payload;}
  catch{throw Error('Malformed signed attestation claim');}
  const pin=c.attesterTrust;
  if(p?.attester_id!==pin.attesterId)
   throw Error('Attestation identity differs from pinned trust');
  const current=trusted.entries.find(e=>e.attester_id===p.attester_id);
  if(!current||current.status!=='ACTIVE')
   throw Error('Attester revoked or missing: historical attestations quarantined');
  if(current.spki_sha256!==pin.spkiSha256||
   current.public_key_pem!==pin.publicKeyPem||
   current.operator_domain!==pin.operatorDomain||
   pin.archiveOperatorDomain!==root.archiveOperatorDomain)
   throw Error('Attester signed roster key or operator binding mismatch');
  if(assigned.has(p.attester_id)&&assigned.get(p.attester_id)!==pin.spkiSha256)
   throw Error('Attester silently re-keyed');
  assigned.set(p.attester_id,pin.spkiSha256);
 }
 return {schema:'palaco.citadel.atelier.attester-trust-succession-verification/1',
  result:'PINNED_COSIGNED_ATTESTER_TRUST_VERIFIED_FOR_MANUAL_REVIEW_ONLY',
  roster_sequence:trusted.sequence,roster_sha256:trusted.head,
  attestation_succession_sequence:checked.sequence,
  attestation_succession_head_sha256:checked.head,
  verified_attesters:assigned.size,revoked_historical_evidence_quarantined:true,
  root_activated:false,remote_custody_proven:false,actual_independence_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Two signed roster authorities and external pins checked; actual independent operations, secure external pin publication and revocation freshness remain unproven'};
}
module.exports={DOMAIN,decode,verifyRosterChain,verifyWithTrust};
