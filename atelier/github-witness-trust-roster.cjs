'use strict';
// v7.21: independently pinned signed witness roster with permanent revocations.
// Organisational labels are policy checks, not proof of actual independence.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyWitnesses}=require('./github-dual-inventory-witness.cjs');
const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-WITNESS-TRUST-ROSTER-V1\n';
const FIELDS=['schema','repository','sequence','previous_sha256','root_signer_id',
 'archive_operator_domain','entries','decision','publication','release_approved','evidence_usable'];
const KEYS=['witness_id','spki_sha256','public_key_pem','operator_domain','status'];
const exact=(v,k)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...k].sort());
function fingerprint(publicKeyPem){
 const k=crypto.createPublicKey(publicKeyPem);
 if(k.asymmetricKeyType!=='ed25519')throw Error('Witness or root key is not Ed25519');
 return sha(k.export({format:'der',type:'spki'}));
}
function decode(bytes,rootTrust){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>120000||
 !rootTrust||!ID.test(rootTrust.signerId||'')||
 !HEX.test(rootTrust.spkiSha256||'')||rootTrust.status!=='ACTIVE')
 throw Error('Missing signed roster or externally pinned active root');
 let e;try{e=JSON.parse(bytes.toString('utf8'));}catch{throw Error('Malformed roster JSON');}
 if(!bytes.equals(canonical(e))||!exact(e,['payload','signature'])||
 !exact(e.payload,FIELDS))
 throw Error('Noncanonical witness roster');
 const p=e.payload;
 if(p.schema!=='palaco.citadel.atelier.witness-trust-roster/1'||
 p.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Number.isSafeInteger(p.sequence)||p.sequence<1||
 !(p.previous_sha256===null||HEX.test(p.previous_sha256||''))||
 p.root_signer_id!==rootTrust.signerId||
 !ID.test(p.archive_operator_domain||'')||
 !Array.isArray(p.entries)||p.entries.length<2||p.entries.length>500||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.evidence_usable!==false)
 throw Error('Invalid witness roster schema or forged authority');
 const seen=new Set(),keys=new Set();
 for(const w of p.entries){
  if(!exact(w,KEYS)||!ID.test(w.witness_id||'')||
   !ID.test(w.operator_domain||'')||w.operator_domain===p.archive_operator_domain||
   !HEX.test(w.spki_sha256||'')||
   !['ACTIVE','REVOKED'].includes(w.status)||
   seen.has(w.witness_id)||keys.has(w.spki_sha256))
   throw Error('Invalid witness identity, roles, duplicate key or revocation state');
  let actual;try{actual=fingerprint(w.public_key_pem);}catch{throw Error('Untrusted witness public key');}
  if(actual!==w.spki_sha256)throw Error('Witness SPKI pin mismatch');
  seen.add(w.witness_id);keys.add(w.spki_sha256);
 }
 if(typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))
 throw Error('Invalid roster signature encoding');
 let root;
 try{
  root=crypto.createPublicKey(rootTrust.publicKeyPem);
  if(root.asymmetricKeyType!=='ed25519'||fingerprint(rootTrust.publicKeyPem)!==rootTrust.spkiSha256)
   throw Error('Root key pin mismatch');
 }catch(err){throw Error('Untrusted roster root: '+err.message);}
 const sig=Buffer.from(e.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==e.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),root,sig))
 throw Error('Invalid witness roster signature');
 if(p.entries.some(w=>w.spki_sha256===rootTrust.spkiSha256))
 throw Error('Witness key cannot also be root signer');
 return p;
}
function verifyRosterChain(bytes,rootTrust,floor){
 if(!Array.isArray(bytes)||bytes.length<1||bytes.length>500||
 !floor||!Number.isSafeInteger(floor.sequence)||floor.sequence<1||
 !HEX.test(floor.head||''))
 throw Error('Independent nonzero roster checkpoint floor required');
 const hashes=[],snapshots=[];let prior=null;
 for(let i=0;i<bytes.length;i++){
  const p=decode(bytes[i],rootTrust),head=sha(bytes[i]);
  if(p.sequence!==i+1||p.previous_sha256!==prior)
   throw Error('Witness roster sequence gap, rollback or fork');
  if(i>0){
   const prev=snapshots.at(-1);
   if(p.archive_operator_domain!==prev.archive_operator_domain||
    p.entries.length<prev.entries.length)
    throw Error('Roster cannot shrink or change archive operator');
   for(let j=0;j<prev.entries.length;j++){
    const old=prev.entries[j],next=p.entries[j];
    if(!next||old.witness_id!==next.witness_id||
     old.spki_sha256!==next.spki_sha256||
     old.public_key_pem!==next.public_key_pem||
     old.operator_domain!==next.operator_domain||
     (old.status==='REVOKED'&&next.status!=='REVOKED'))
     throw Error('Witness revocation or identity history rewritten');
   }
  }
  snapshots.push(p);hashes.push(head);prior=head;
 }
 if(hashes.length<floor.sequence||hashes[floor.sequence-1]!==floor.head)
 throw Error('Witness roster below external minimum or mismatched head pin');
 return {sequence:snapshots.length,head:prior,entries:snapshots.at(-1).entries,
  archive_operator_domain:snapshots.at(-1).archive_operator_domain,
  decision:'HOLD',publication:'DENY',release_approved:false};
}
function verifyUsingRoster(inventoryChain,checkpointTrust,checkpointFloor,
 witnesses,rosterChain,rootTrust,rosterFloor,now,usedIds=[]){
 const roster=verifyRosterChain(rosterChain,rootTrust,rosterFloor);
 if(!Array.isArray(witnesses)||witnesses.length!==2)
 throw Error('Exactly two signed witness observations required');
 const trusts=[],domains=new Set();
 for(const bytes of witnesses){
  if(!Buffer.isBuffer(bytes)||bytes.length>16000)throw Error('Invalid witness envelope');
  let e;try{e=JSON.parse(bytes.toString('utf8'));}catch{throw Error('Malformed witness envelope');}
  if(!bytes.equals(canonical(e))||!e.payload||!ID.test(e.payload.witness_id||''))
   throw Error('Invalid witness claim');
  const w=roster.entries.find(v=>v.witness_id===e.payload.witness_id);
  if(!w||w.status!=='ACTIVE'||domains.has(w.operator_domain))
   throw Error('Revoked witness or same operator domain');
  domains.add(w.operator_domain);
  trusts.push({witnessId:w.witness_id,spkiSha256:w.spki_sha256,
   publicKeyPem:w.public_key_pem,status:w.status});
 }
 const check=verifyWitnesses(inventoryChain,checkpointTrust,checkpointFloor,
  witnesses,trusts,now,usedIds);
 return {...check,roster_sequence:roster.sequence,roster_sha256:roster.head,
  operator_separation_checked:true,
  externally_independent_witnesses_proven:false,
  limitation:'Signed roster and distinct declared operator domains checked; actual organisational independence, remote custody, root trust and pin publication remain external'};
}
module.exports={decode,verifyRosterChain,verifyUsingRoster,DOMAIN};
