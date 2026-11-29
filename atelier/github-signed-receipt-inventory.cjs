'use strict';
// v7.19: read-only verification of a fully signed, append-only inventory checkpoint chain.
// The minimum sequence AND its exact envelope hash must come from outside this code/runner.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {audit}=require('./github-receipt-archive-audit.cjs');
const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-RECEIPT-INVENTORY-CHECKPOINT-V1\n';
const FIELDS=['schema','repository','sequence','previous_sha256','signer_id',
 'inventory_sha256','inventory','decision','publication','release_approved','remote_custody_proven'];
const EXACT=(v,fields)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...fields].sort());
function unpack(raw,trust){
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>160000||
 !trust||!ID.test(trust.signerId||'')||!HEX.test(trust.spkiSha256||'')||
 trust.status!=='ACTIVE')
 throw Error('Missing checkpoint or externally trusted active signer');
 let e;try{e=JSON.parse(raw.toString('utf8'));}catch{throw Error('Malformed checkpoint JSON');}
 if(!EXACT(e,['payload','signature'])||!raw.equals(canonical(e))||
 !EXACT(e.payload,FIELDS)||typeof e.signature!=='string'||
 !/^[A-Za-z0-9_-]{86}$/.test(e.signature))
 throw Error('Noncanonical checkpoint or unexpected fields');
 const p=e.payload,inv=p.inventory;
 if(p.schema!=='palaco.citadel.atelier.signed-receipt-inventory-checkpoint/1'||
 p.repository!=='Maurits-pixe/PALACO-Citadel'||
 !Number.isSafeInteger(p.sequence)||p.sequence<1||
 !(p.previous_sha256===null||HEX.test(p.previous_sha256||''))||
 p.signer_id!==trust.signerId||
 !HEX.test(p.inventory_sha256||'')||p.inventory_sha256!==sha(canonical(inv))||
 !EXACT(inv,['schema','entries','decision','publication','release_approved','remote_custody_proven'])||
 inv.schema!=='palaco.citadel.atelier.external-receipt-inventory/1'||
 !Array.isArray(inv.entries)||inv.entries.length<1||inv.entries.length>1000||
 inv.decision!=='HOLD'||inv.publication!=='DENY'||
 inv.release_approved!==false||inv.remote_custody_proven!==false||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Invalid checkpoint or forged authority');
 const seen=new Set();
 for(const item of inv.entries){
  if(!EXACT(item,['proposal_id','manifest_sha256'])||
   !HEX.test(item.proposal_id||'')||!HEX.test(item.manifest_sha256||'')||
   seen.has(item.proposal_id))
   throw Error('Invalid or duplicate pinned archive identity');
  seen.add(item.proposal_id);
 }
 let key;
 try{
  key=crypto.createPublicKey(trust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==trust.spkiSha256)
   throw Error('Pinned signer key mismatch');
 }catch(err){throw Error('Untrusted inventory signer: '+err.message);}
 const sig=Buffer.from(e.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==e.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,sig))
 throw Error('Invalid Ed25519 inventory checkpoint signature');
 return p;
}
function verifyChain(rawCheckpoints,trust,floor){
 if(!Array.isArray(rawCheckpoints)||rawCheckpoints.length<1||
 rawCheckpoints.length>1000||
 !floor||!Number.isSafeInteger(floor.sequence)||floor.sequence<1||
 !HEX.test(floor.head||''))
 throw Error('Independent nonzero inventory checkpoint floor is mandatory');
 const hashes=[],snapshots=[];
 let prior=null,prevEntries=[];
 for(let i=0;i<rawCheckpoints.length;i++){
  const p=unpack(rawCheckpoints[i],trust),digest=sha(rawCheckpoints[i]);
  if(p.sequence!==i+1||p.previous_sha256!==prior||
    (i===0&&p.previous_sha256!==null))
   throw Error('Inventory checkpoint missing sequence, fork or hash-chain discontinuity');
  if(i>0){
   if(p.inventory.entries.length<prevEntries.length)
    throw Error('Archive inventory truncated between signed checkpoints');
   for(let j=0;j<prevEntries.length;j++){
    if(JSON.stringify(p.inventory.entries[j])!==JSON.stringify(prevEntries[j]))
     throw Error('Archive inventory reordered or retroactively changed');
   }
  }
  hashes.push(digest);snapshots.push(p);prior=digest;
  prevEntries=p.inventory.entries;
 }
 if(rawCheckpoints.length<floor.sequence||
 hashes[floor.sequence-1]!==floor.head)
 throw Error('Inventory checkpoint rolled back or differs from independent pin');
 const latest=snapshots.at(-1);
 return {inventory:latest.inventory,sequence:latest.sequence,head:prior,
  chain_sha256:sha(canonical(hashes)),inventory_sha256:latest.inventory_sha256,
  decision:'HOLD',publication:'DENY',release_approved:false,
  remote_custody_proven:false};
}
function auditSignedInventory(root,rawCheckpoints,trust,floor,contexts){
 const checkpoint=verifyChain(rawCheckpoints,trust,floor);
 const verification=audit(root,checkpoint.inventory,contexts);
 if(verification.inventory_sha256!==checkpoint.inventory_sha256)
  throw Error('Signed archive inventory binding mismatch');
 return {schema:'palaco.citadel.atelier.signed-receipt-archive-audit/1',
  result:'EXTERNALLY_PINNED_SIGNED_INVENTORY_AND_LOCAL_ARCHIVES_VERIFIED',
  checkpoint_sequence:checkpoint.sequence,checkpoint_sha256:checkpoint.head,
  chain_sha256:checkpoint.chain_sha256,inventory_sha256:checkpoint.inventory_sha256,
  archive_count:verification.archive_count,
  audit_aggregate_sha256:verification.aggregate_sha256,
  external_custody_proven:false,independent_recipient_custody_proven:false,
  transfer_performed:false,recovery_authorized:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Authenticated signer and externally pinned history do not prove independent signer administration, remote receipt custody or authorized release'};
}
module.exports={unpack,verifyChain,auditSignedInventory,DOMAIN};
